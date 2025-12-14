package models

import "time"

// CVE represents a Common Vulnerabilities and Exposures entry
type CVE struct {
	ID          string    `json:"id"`
	DomainName  string    `json:"domain_name"`
	Description string    `json:"description"`
	Severity    string    `json:"severity"` // critical, high, medium, low
	Port        string    `json:"port"`
	Service     string    `json:"service"`
	FoundAt     time.Time `json:"found_at"`
}

// NewCVE creates a new CVE instance
func NewCVE(id, domain, description, severity, port, service string) *CVE {
	return &CVE{
		ID:          id,
		DomainName:  domain,
		Description: description,
		Severity:    severity,
		Port:        port,
		Service:     service,
		FoundAt:     time.Now(),
	}
}

// GetSeverityColor returns the color code for the severity
func (c *CVE) GetSeverityColor() string {
	switch c.Severity {
	case "critical":
		return "red"
	case "high":
		return "orange"
	case "medium":
		return "yellow"
	case "low":
		return "green"
	default:
		return "white"
	}
}
