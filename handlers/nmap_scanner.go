package handlers

import (
	"cve-lookup/models"
	"fmt"
	"math/rand"
	"time"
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

// ScanDomain simulates scanning a domain with nmap
// In production, this would execute actual nmap commands
func (ns *NmapScanner) ScanDomain(domain *models.Domain) error {
	domain.Lock()
	name := domain.Name
	ip := domain.IP
	domain.Unlock()

	if ns.onLog != nil {
		ns.onLog("INFO", fmt.Sprintf("Starting nmap scan for %s (%s)", name, ip))
	}

	// Simulate nmap scan stages
	stages := []string{
		"Initiating Ping Scan",
		"Scanning ports",
		"Initiating Service scan",
		"Detecting OS",
		"NSE: Script scanning",
	}

	for _, stage := range stages {
		if ns.onLog != nil {
			ns.onLog("SCAN", fmt.Sprintf("[%s] %s", name, stage))
		}
		time.Sleep(time.Duration(200+rand.Intn(300)) * time.Millisecond)
	}

	// Simulate discovering open ports
	ports := []string{"22/tcp", "80/tcp", "443/tcp", "3306/tcp"}
	numPorts := 1 + rand.Intn(len(ports))

	for i := 0; i < numPorts; i++ {
		port := ports[rand.Intn(len(ports))]
		if ns.onLog != nil {
			ns.onLog("INFO", fmt.Sprintf("[%s] Discovered open port %s", name, port))
		}
		time.Sleep(100 * time.Millisecond)
	}

	if ns.onLog != nil {
		ns.onLog("INFO", fmt.Sprintf("Nmap scan completed for %s", name))
	}

	return nil
}

// QuickScan performs a quick port scan
func (ns *NmapScanner) QuickScan(domain *models.Domain) error {
	domain.Lock()
	name := domain.Name
	domain.Unlock()

	if ns.onLog != nil {
		ns.onLog("INFO", fmt.Sprintf("Quick scan initiated for %s", name))
	}

	time.Sleep(500 * time.Millisecond)

	if ns.onLog != nil {
		ns.onLog("INFO", fmt.Sprintf("Quick scan completed for %s", name))
	}

	return nil
}
