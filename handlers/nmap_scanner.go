package handlers

import (
	"bufio"
	"cve-lookup/models"
	"fmt"
	"os/exec"
	"strings"
)

// NmapScanner handles nmap scanning operations
type NmapScanner struct {
	onLog func(string, string)
}

// NewNmapScanner creates a new nmap scanner
func NewNmapScanner() *NmapScanner {
	return &NmapScanner{}
}

// SetLogCallback sets the logging callback
func (ns *NmapScanner) SetLogCallback(callback func(level, message string)) {
	ns.onLog = callback
}

// ScanDomain executes actual nmap command
func (ns *NmapScanner) ScanDomain(domain *models.Domain) error {
	domain.Lock()
	name := domain.Name
	ip := domain.IP
	domain.Unlock()

	if ip == "" {
		return fmt.Errorf("cannot scan domain without resolved IP")
	}

	if ns.onLog != nil {
		ns.onLog("INFO", fmt.Sprintf("Starting nmap scan for %s (%s)", name, ip))
	}

	// Run nmap -T4 (aggressive timing) -F (fast scan, top 100 ports)
	cmd := exec.Command("nmap", "-T4", "-F", ip)
	
	// Get stdout pipe
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("failed to get stdout pipe: %w", err)
	}

	// Start command
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start nmap: %w", err)
	}

	// Read output line by line
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := scanner.Text()
		if ns.onLog != nil {
			// Filter interesting lines to log
			if strings.Contains(line, "open") || strings.Contains(line, "Nmap scan report") {
				ns.onLog("SCAN", fmt.Sprintf("[%s] %s", name, line))
			}
		}
	}

	// Wait for command to finish
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("nmap command failed: %w", err)
	}

	if ns.onLog != nil {
		ns.onLog("INFO", fmt.Sprintf("Nmap scan completed for %s", name))
	}

	return nil
}

// QuickScan performs a quick port scan
func (ns *NmapScanner) QuickScan(domain *models.Domain) error {
	// Re-use ScanDomain for now as it is already fast (-F)
	return ns.ScanDomain(domain)
}
