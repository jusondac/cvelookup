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
	domain.Unlock()

	// Simulate finding CVEs (random for demonstration)
	numCVEs := rand.Intn(5) // 0-4 CVEs

	if numCVEs == 0 {
		if cc.onLog != nil {
			cc.onLog("INFO", fmt.Sprintf("No CVEs found for %s", domain.Name))
		}
	} else {
		if cc.onLog != nil {
			cc.onLog("SCAN", fmt.Sprintf("Found %d potential CVEs for %s", numCVEs, domain.Name))
		}

		for i := 0; i < numCVEs; i++ {
			cve := cc.generateMockCVE(domain.Name, i)
			cc.stateManager.AddCVE(cve)

			if cc.onLog != nil {
				cc.onLog("CVE", fmt.Sprintf("Found %s on %s (Severity: %s)", cve.ID, domain.Name, cve.Severity))
			}

			if cc.onCVEFound != nil {
				cc.onCVEFound(cve)
			}

			// Simulate scanning delay between CVEs
			time.Sleep(200 * time.Millisecond)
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

// generateMockCVE generates a mock CVE for demonstration
func (cc *CVEChecker) generateMockCVE(domainName string, index int) *models.CVE {
	year := 2020 + rand.Intn(5)
	id := fmt.Sprintf("CVE-%d-%05d", year, rand.Intn(99999))

	severities := []string{"critical", "high", "medium", "low"}
	severity := severities[rand.Intn(len(severities))]

	ports := []string{"80", "443", "22", "21", "3306", "5432", "8080"}
	port := ports[rand.Intn(len(ports))]

	services := []string{"HTTP", "HTTPS", "SSH", "FTP", "MySQL", "PostgreSQL", "Tomcat"}
	service := services[rand.Intn(len(services))]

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

	return models.NewCVE(id, domainName, description, severity, port, service)
}

// GetCVEsForDomain returns all CVEs for a specific domain
func (cc *CVEChecker) GetCVEsForDomain(domainName string) []*models.CVE {
	return cc.stateManager.GetCVEsForDomain(domainName)
}
