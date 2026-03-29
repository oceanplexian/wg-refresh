package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Config struct {
	hostname      string
	checkInterval time.Duration
	noop          bool
	wgInterface   string
	logLevel      string
	timeout       time.Duration
	configPath    string
	autoDiscover  bool
}

type DNSMonitor struct {
	config              Config
	lastIP              string
	logger              *log.Logger
	ctx                 context.Context
	cancel              context.CancelFunc
	mu                  sync.RWMutex
	consecutiveFailures int
	lastFailureTime     time.Time
	circuitOpen         bool
	lastSuccessTime     time.Time
}

func main() {
	var config Config
	var intervalMinutes int

	// Command line flags
	flag.StringVar(&config.hostname, "hostname", "", "Hostname to monitor for IP changes (optional if auto-discover is used)")
	flag.IntVar(&intervalMinutes, "interval", 5, "Check interval in minutes")
	flag.BoolVar(&config.noop, "noop", true, "Noop mode - only log what would be done (default: true)")
	flag.StringVar(&config.wgInterface, "interface", "wg0", "WireGuard interface name")
	flag.StringVar(&config.logLevel, "log-level", "info", "Log level (debug, info, warn, error)")
	flag.DurationVar(&config.timeout, "timeout", 10*time.Second, "DNS lookup timeout")
	flag.StringVar(&config.configPath, "config", "", "Path to WireGuard config file (auto-detects from interface name if not provided)")
	flag.BoolVar(&config.autoDiscover, "auto-discover", true, "Auto-discover hostname from WireGuard config file (default: true)")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [options]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "\nA robust WireGuard DNS monitor that restarts WireGuard when the monitored hostname's IP changes.\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  %s -noop=false                                    # Auto-discover hostname from /etc/wireguard/wg0.conf\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -hostname vpn.example.com -noop=false         # Specify hostname manually\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -interface wg1 -interval 2 -noop=false        # Use wg1 interface, check every 2 minutes\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -config /path/to/wg.conf -noop=false          # Use custom config file path\n", os.Args[0])
	}

	flag.Parse()

	// Auto-discover hostname from WireGuard config if needed
	if config.autoDiscover && config.hostname == "" {
		if config.configPath == "" {
			config.configPath = fmt.Sprintf("/etc/wireguard/%s.conf", config.wgInterface)
		}

		discoveredHostname, err := discoverHostnameFromConfig(config.configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error auto-discovering hostname from %s: %v\n", config.configPath, err)
			fmt.Fprintf(os.Stderr, "Please specify hostname manually with -hostname flag\n\n")
			flag.Usage()
			os.Exit(1)
		}
		config.hostname = discoveredHostname
	}

	// Validate required parameters
	if config.hostname == "" {
		fmt.Fprintf(os.Stderr, "Error: hostname is required (use -hostname flag or enable -auto-discover)\n\n")
		flag.Usage()
		os.Exit(1)
	}

	config.checkInterval = time.Duration(intervalMinutes) * time.Minute

	// Validate interval
	if config.checkInterval < time.Minute {
		fmt.Fprintf(os.Stderr, "Error: interval must be at least 1 minute\n")
		os.Exit(1)
	}

	// Create logger
	logger := log.New(os.Stdout, "", log.LstdFlags|log.Lshortfile)

	// Create context for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())

	monitor := &DNSMonitor{
		config:          config,
		logger:          logger,
		ctx:             ctx,
		cancel:          cancel,
		lastSuccessTime: time.Now(),
	}

	// Log startup configuration
	mode := "NOOP"
	if !config.noop {
		mode = "PRODUCTION"
	}

	logger.Printf("Starting WireGuard DNS Monitor in %s mode", mode)
	logger.Printf("Monitoring hostname: %s", config.hostname)
	if config.autoDiscover {
		logger.Printf("Hostname auto-discovered from: %s", config.configPath)
	}
	logger.Printf("Check interval: %s", config.checkInterval)
	logger.Printf("WireGuard interface: %s", config.wgInterface)
	logger.Printf("DNS timeout: %s", config.timeout)

	// Setup signal handling for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Start monitoring in a goroutine
	go monitor.start()

	// Start memory monitoring goroutine
	go monitor.monitorResources()

	// Wait for shutdown signal
	sig := <-sigChan
	logger.Printf("Received signal %v, shutting down gracefully...", sig)
	cancel()

	// Give some time for cleanup
	time.Sleep(2 * time.Second)
	logger.Println("Shutdown complete")
}

func (dm *DNSMonitor) start() {
	dm.logger.Println("DNS monitoring started")

	// Perform initial DNS lookup
	if err := dm.performCheck(); err != nil {
		dm.logger.Printf("Initial DNS check failed: %v", err)
		if !dm.config.noop {
			dm.logger.Println("Continuing despite initial failure...")
		}
	}

	ticker := time.NewTicker(dm.config.checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-dm.ctx.Done():
			dm.logger.Println("DNS monitoring stopped")
			return
		case <-ticker.C:
			if dm.shouldSkipCheck() {
				continue
			}

			if err := dm.performCheck(); err != nil {
				dm.handleFailure(err)
			} else {
				dm.handleSuccess()
			}
		}
	}
}

func (dm *DNSMonitor) performCheck() error {
	dm.logger.Printf("Performing DNS lookup for %s", dm.config.hostname)

	// Create context with timeout for DNS lookup
	ctx, cancel := context.WithTimeout(dm.ctx, dm.config.timeout)
	defer cancel()

	// Perform DNS lookup using external DNS servers
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: time.Second * 2,
			}
			// Try 8.8.8.8 first, fallback to 1.1.1.1
			dm.logger.Printf("Using external DNS server for lookup...")
			conn, err := d.DialContext(ctx, network, "8.8.8.8:53")
			if err != nil {
				dm.logger.Printf("8.8.8.8 failed, trying 1.1.1.1: %v", err)
				conn, err = d.DialContext(ctx, network, "1.1.1.1:53")
				if err != nil {
					dm.logger.Printf("Both DNS servers failed: %v", err)
				} else {
					dm.logger.Printf("Successfully connected to 1.1.1.1:53")
				}
			} else {
				dm.logger.Printf("Successfully connected to 8.8.8.8:53")
			}
			return conn, err
		},
	}
	ips, err := resolver.LookupIPAddr(ctx, dm.config.hostname)
	if err != nil {
		return fmt.Errorf("DNS lookup failed: %w", err)
	}

	if len(ips) == 0 {
		return fmt.Errorf("no IP addresses found for %s", dm.config.hostname)
	}

	// Get the first IPv4 address
	var currentIP string
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			currentIP = ip.IP.String()
			break
		}
	}

	if currentIP == "" {
		return fmt.Errorf("no IPv4 address found for %s", dm.config.hostname)
	}

	dm.logger.Printf("Current IP for %s: %s", dm.config.hostname, currentIP)

	dm.mu.Lock()
	defer dm.mu.Unlock()

	// Check if IP has changed
	if dm.lastIP == "" {
		// On startup, check if WireGuard's actual endpoint differs from DNS.
		// This handles the case where a previous restart failed and the service
		// was restarted — without this, the stale endpoint persists forever.
		wgIP := dm.getCurrentWGEndpointIP()
		if wgIP != "" && wgIP != currentIP {
			dm.logger.Printf("Startup reconciliation: WireGuard endpoint (%s) differs from DNS (%s), restarting", wgIP, currentIP)
			if err := dm.restartWireGuard(); err != nil {
				return fmt.Errorf("startup reconciliation failed: %w", err)
			}
		}
		dm.logger.Printf("Initial IP recorded: %s", currentIP)
		dm.lastIP = currentIP
		return nil
	}

	if dm.lastIP != currentIP {
		dm.logger.Printf("IP change detected! %s -> %s", dm.lastIP, currentIP)

		if err := dm.restartWireGuard(); err != nil {
			return fmt.Errorf("failed to restart WireGuard: %w", err)
		}

		dm.lastIP = currentIP
		dm.logger.Printf("IP updated to: %s", currentIP)
	} else {
		dm.logger.Printf("No IP change detected (still %s)", currentIP)
	}

	return nil
}

func (dm *DNSMonitor) restartWireGuard() error {
	if dm.config.noop {
		dm.logger.Printf("[NOOP] Would restart WireGuard interface: %s", dm.config.wgInterface)
		dm.logger.Printf("[NOOP] Commands that would be executed:")
		dm.logger.Printf("[NOOP]   sudo wg-quick down %s", dm.config.wgInterface)
		dm.logger.Printf("[NOOP]   sudo wg-quick up %s", dm.config.wgInterface)
		return nil
	}

	// Retry WireGuard restart up to 3 times with exponential backoff
	maxRetries := 3
	for attempt := 1; attempt <= maxRetries; attempt++ {
		if attempt > 1 {
			backoffDuration := time.Duration(attempt*attempt) * time.Second // 1s, 4s, 9s
			dm.logger.Printf("Retrying WireGuard restart in %v (attempt %d/%d)", backoffDuration, attempt, maxRetries)
			time.Sleep(backoffDuration)
		}

		dm.logger.Printf("Restarting WireGuard interface: %s (attempt %d/%d)", dm.config.wgInterface, attempt, maxRetries)

		if err := dm.attemptWireGuardRestart(); err != nil {
			if attempt == maxRetries {
				return fmt.Errorf("failed to restart WireGuard after %d attempts: %w", maxRetries, err)
			}
			dm.logger.Printf("WireGuard restart attempt %d failed: %v", attempt, err)
			continue
		}

		dm.logger.Printf("WireGuard interface restarted successfully on attempt %d", attempt)
		return nil
	}

	return fmt.Errorf("unexpected error in retry loop")
}

func (dm *DNSMonitor) attemptWireGuardRestart() error {
	// Stop WireGuard interface
	dm.logger.Printf("Stopping WireGuard interface...")
	downCmd := exec.CommandContext(dm.ctx, "sudo", "wg-quick", "down", dm.config.wgInterface)
	downOutput, err := downCmd.CombinedOutput()
	if err != nil {
		// Don't fail if interface is already down
		if !strings.Contains(string(downOutput), "is not a WireGuard interface") &&
			!strings.Contains(string(downOutput), "Unable to access interface") {
			return fmt.Errorf("failed to stop WireGuard: %w, output: %s", err, string(downOutput))
		}
		dm.logger.Printf("Interface was already down or not found: %s", string(downOutput))
	} else {
		dm.logger.Printf("WireGuard interface stopped successfully")
	}

	// Small delay between down and up
	time.Sleep(2 * time.Second)

	// Start WireGuard interface
	dm.logger.Printf("Starting WireGuard interface...")
	upCmd := exec.CommandContext(dm.ctx, "sudo", "wg-quick", "up", dm.config.wgInterface)
	upOutput, err := upCmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to start WireGuard: %w, output: %s", err, string(upOutput))
	}

	dm.logger.Printf("WireGuard output: %s", strings.TrimSpace(string(upOutput)))
	return nil
}

// getCurrentWGEndpointIP reads the actual endpoint IP from the running WireGuard interface
func (dm *DNSMonitor) getCurrentWGEndpointIP() string {
	cmd := exec.CommandContext(dm.ctx, "sudo", "wg", "show", dm.config.wgInterface, "endpoints")
	output, err := cmd.CombinedOutput()
	if err != nil {
		dm.logger.Printf("Failed to read WireGuard endpoints: %v", err)
		return ""
	}
	// Output format: "<pubkey>\t<ip>:<port>\n"
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			endpoint := parts[1]
			if idx := strings.LastIndex(endpoint, ":"); idx > 0 {
				return endpoint[:idx]
			}
		}
	}
	return ""
}

// discoverHostnameFromConfig parses a WireGuard config file and extracts the endpoint hostname
func discoverHostnameFromConfig(configPath string) (string, error) {
	file, err := os.Open(configPath)
	if err != nil {
		return "", fmt.Errorf("failed to open config file: %w", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	endpointRegex := regexp.MustCompile(`^\s*Endpoint\s*=\s*([^:]+):.*$`)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Skip comments and empty lines
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Look for Endpoint line
		matches := endpointRegex.FindStringSubmatch(line)
		if len(matches) >= 2 {
			hostname := strings.TrimSpace(matches[1])

			// Validate that it's not an IP address
			if net.ParseIP(hostname) != nil {
				return "", fmt.Errorf("endpoint is an IP address (%s), not a hostname", hostname)
			}

			return hostname, nil
		}
	}

	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("error reading config file: %w", err)
	}

	return "", fmt.Errorf("no Endpoint found in config file")
}

// shouldSkipCheck implements circuit breaker and exponential backoff
func (dm *DNSMonitor) shouldSkipCheck() bool {
	dm.mu.RLock()
	defer dm.mu.RUnlock()

	now := time.Now()

	// Circuit breaker: if we have too many consecutive failures, open the circuit
	if dm.consecutiveFailures >= 10 {
		if !dm.circuitOpen {
			dm.logger.Printf("Circuit breaker opened after %d consecutive failures", dm.consecutiveFailures)
			dm.circuitOpen = true
		}

		// Keep circuit open for exponentially increasing time
		backoffDuration := time.Duration(dm.consecutiveFailures-10+1) * 5 * time.Minute
		if backoffDuration > 60*time.Minute {
			backoffDuration = 60 * time.Minute // Cap at 1 hour
		}

		if now.Sub(dm.lastFailureTime) < backoffDuration {
			if dm.consecutiveFailures%20 == 0 { // Log every 20th skip to avoid spam
				dm.logger.Printf("Circuit breaker: skipping check, %d failures, next attempt in %v",
					dm.consecutiveFailures, backoffDuration-now.Sub(dm.lastFailureTime))
			}
			return true
		}
	}

	// Exponential backoff for recent failures (less than circuit breaker threshold)
	if dm.consecutiveFailures > 0 && dm.consecutiveFailures < 10 {
		backoffDuration := time.Duration(1<<uint(dm.consecutiveFailures)) * time.Second
		if backoffDuration > 5*time.Minute {
			backoffDuration = 5 * time.Minute // Cap at 5 minutes for normal backoff
		}

		if now.Sub(dm.lastFailureTime) < backoffDuration {
			return true
		}
	}

	return false
}

// handleFailure implements failure tracking and logging
func (dm *DNSMonitor) handleFailure(err error) {
	dm.mu.Lock()
	defer dm.mu.Unlock()

	dm.consecutiveFailures++
	dm.lastFailureTime = time.Now()

	// Log with different severity based on failure count
	if dm.consecutiveFailures == 1 {
		dm.logger.Printf("DNS check failed: %v", err)
	} else if dm.consecutiveFailures <= 5 {
		dm.logger.Printf("DNS check failed (%d consecutive): %v", dm.consecutiveFailures, err)
	} else if dm.consecutiveFailures == 10 {
		dm.logger.Printf("CRITICAL: DNS check failed %d times consecutively, opening circuit breaker: %v", dm.consecutiveFailures, err)
	} else if dm.consecutiveFailures%10 == 0 { // Log every 10th failure to avoid spam
		dm.logger.Printf("CRITICAL: DNS check failed %d times consecutively: %v", dm.consecutiveFailures, err)
	}

	// Health check: warn if no success for a long time
	if time.Since(dm.lastSuccessTime) > 2*time.Hour {
		dm.logger.Printf("WARNING: No successful DNS checks for %v", time.Since(dm.lastSuccessTime))
	}
}

// handleSuccess resets failure counters and logs recovery
func (dm *DNSMonitor) handleSuccess() {
	dm.mu.Lock()
	defer dm.mu.Unlock()

	wasInFailureState := dm.consecutiveFailures > 0

	if wasInFailureState {
		dm.logger.Printf("DNS check recovered after %d consecutive failures", dm.consecutiveFailures)
	}

	if dm.circuitOpen {
		dm.logger.Printf("Circuit breaker closed - service recovered")
		dm.circuitOpen = false
	}

	dm.consecutiveFailures = 0
	dm.lastSuccessTime = time.Now()

	// Log periodic health status (every hour when healthy)
	if !wasInFailureState && time.Since(dm.lastSuccessTime) < time.Minute {
		// Only log hourly when we're healthy and this is a fresh success
		go dm.logPeriodicHealth()
	}
}

// logPeriodicHealth logs health status periodically
func (dm *DNSMonitor) logPeriodicHealth() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-dm.ctx.Done():
			return
		case <-ticker.C:
			dm.mu.RLock()
			if dm.consecutiveFailures == 0 {
				dm.logger.Printf("Health check: Service healthy, last success %v ago", time.Since(dm.lastSuccessTime))
			}
			dm.mu.RUnlock()
		}
	}
}

// monitorResources monitors memory usage and triggers GC if needed
func (dm *DNSMonitor) monitorResources() {
	ticker := time.NewTicker(15 * time.Minute) // Check every 15 minutes
	defer ticker.Stop()

	for {
		select {
		case <-dm.ctx.Done():
			return
		case <-ticker.C:
			var m runtime.MemStats
			runtime.ReadMemStats(&m)

			// Convert bytes to MB for readability
			allocMB := m.Alloc / 1024 / 1024
			sysMB := m.Sys / 1024 / 1024

			// Log memory usage every hour or if high
			if allocMB > 50 || time.Now().Minute() < 15 { // Log if >50MB or during first 15min of hour
				dm.logger.Printf("Memory usage: Alloc=%dMB, Sys=%dMB, NumGC=%d", allocMB, sysMB, m.NumGC)
			}

			// Force GC if memory usage is high (>100MB allocated)
			if allocMB > 100 {
				dm.logger.Printf("High memory usage detected (%dMB), forcing garbage collection", allocMB)
				runtime.GC()

				// Check again after GC
				runtime.ReadMemStats(&m)
				newAllocMB := m.Alloc / 1024 / 1024
				dm.logger.Printf("After GC: Memory usage: Alloc=%dMB (freed %dMB)", newAllocMB, allocMB-newAllocMB)
			}

			// Reset failure counters if they're getting too high (prevent overflow)
			dm.mu.Lock()
			if dm.consecutiveFailures > 1000 {
				dm.logger.Printf("Resetting failure counter from %d to prevent overflow", dm.consecutiveFailures)
				dm.consecutiveFailures = 100 // Keep some history but prevent unbounded growth
			}
			dm.mu.Unlock()
		}
	}
}
