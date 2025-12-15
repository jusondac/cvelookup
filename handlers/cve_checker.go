package handlers

import (
	"cve-lookup/models"
	"fmt"
	"math/rand"
	"time"
)

// CVEChecker handles CVE scanning operations
type CVEChecker struct {
	stateManager *StateManager
	onLog        func(string, string)
	onCVEFound   func(*models.CVE)
}

// NewCVEChecker creates a new CVE checker
func NewCVEChecker(stateManager *StateManager) *CVEChecker {
	return &CVEChecker{
		stateManager: stateManager,
	}
}

// SetLogCallback sets the logging callback
func (cc *CVEChecker) SetLogCallback(callback func(level, message string)) {
	cc.onLog = callback
}

// SetCVEFoundCallback sets the CVE found callback
func (cc *CVEChecker) SetCVEFoundCallback(callback func(*models.CVE)) {
	cc.onCVEFound = callback
}

// CheckDomain simulates checking a domain for CVEs
// In production, this would use actual vulnerability scanning tools
func (cc *CVEChecker) CheckDomain(domain *models.Domain) error {
	if cc.onLog != nil {
		cc.onLog("INFO", fmt.Sprintf("Starting CVE scan for %s (Simulation)", domain.Name))
		cc.onLog("INFO", "Note: Real CVE lookup requires external vulnerability database/API")
	}

	// Simulate scanning delay
	time.Sleep(1000 * time.Millisecond)

	// Update domain status
	domain.Lock()
	domain.Status = "scanning"
	domain.LastChecked = time.Now()
	ports := domain.Ports // Copy ports for analysis
	domain.Unlock()

	if len(ports) == 0 {
		if cc.onLog != nil {
			cc.onLog("INFO", fmt.Sprintf("No open ports found for %s - skipping CVE check", domain.Name))
		}
		return nil
	}

	// Generate mock CVEs based on discovered ports
	if cc.onLog != nil {
		cc.onLog("SCAN", fmt.Sprintf("Analyzing %d open ports for vulnerabilities...", len(ports)))
	}

	for _, port := range ports {
		// Simulate finding CVEs for this service
		// In a real app, we would query a DB with the service name and version
		if shouldGenerateCVE(port.Service) {
			cve := cc.generateMockCVEForService(domain.Name, port)
			cc.stateManager.AddCVE(cve)

			if cc.onLog != nil {
				cc.onLog("CVE", fmt.Sprintf("Found %s on %s (Port: %s, Service: %s)", cve.ID, domain.Name, port.Port, port.Service))
			}

			if cc.onCVEFound != nil {
				cc.onCVEFound(cve)
			}

			time.Sleep(100 * time.Millisecond)
		}
	}

	// Update domain status
	domain.Lock()
	domain.Status = "active"
	domain.Unlock()

	if cc.onLog != nil {
		cc.onLog("INFO", fmt.Sprintf("Completed CVE scan for %s", domain.Name))
	}

	return nil
}

// shouldGenerateCVE determines if we should simulate a CVE for a service
func shouldGenerateCVE(service string) bool {
	// 30% chance of finding a CVE for any given service
	return rand.Float32() < 0.3
}

// generateMockCVEForService generates a mock CVE based on real service info
func (cc *CVEChecker) generateMockCVEForService(domainName string, port models.PortInfo) *models.CVE {
	year := 2020 + rand.Intn(5)
	id := fmt.Sprintf("CVE-%d-%05d", year, rand.Intn(99999))

	severities := []string{"critical", "high", "medium", "low"}
	severity := severities[rand.Intn(len(severities))]

	descriptions := []string{
		"Buffer overflow vulnerability allowing remote code execution",
		"SQL injection vulnerability in authentication module",
		"Cross-site scripting (XSS) vulnerability in user input fields",
		"Privilege escalation vulnerability in service configuration",
		"Denial of service vulnerability in request handler",
		"Authentication bypass vulnerability in login mechanism",
		"Information disclosure vulnerability in error messages",
	}
	description := descriptions[rand.Intn(len(descriptions))]

	return models.NewCVE(id, domainName, description, severity, port.Port, port.Service)
}

// GetCVEsForDomain returns all CVEs for a specific domain
func (cc *CVEChecker) GetCVEsForDomain(domainName string) []*models.CVE {
	return cc.stateManager.GetCVEsForDomain(domainName)
}
