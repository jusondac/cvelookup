package models

import (
	"encoding/json"
	"time"
)

// AppState represents the application state to be persisted
type AppState struct {
	Domains        []*Domain `json:"domains"`
	CVEs           []*CVE    `json:"cves"`
	LastSaved      time.Time `json:"last_saved"`
	SelectedDomain int       `json:"selected_domain"`
}

// NewAppState creates a new application state
func NewAppState() *AppState {
	return &AppState{
		Domains:        make([]*Domain, 0),
		CVEs:           make([]*CVE, 0),
		LastSaved:      time.Now(),
		SelectedDomain: -1,
	}
}

// AddDomain adds a domain to the state
func (s *AppState) AddDomain(domain *Domain) {
	s.Domains = append(s.Domains, domain)
}

// DeleteDomain removes a domain from the state
func (s *AppState) DeleteDomain(domainName string) {
	// Remove domain
	for i, d := range s.Domains {
		if d.Name == domainName {
			s.Domains = append(s.Domains[:i], s.Domains[i+1:]...)
			break
		}
	}

	// Remove associated CVEs
	var newCVEs []*CVE
	for _, cve := range s.CVEs {
		if cve.DomainName != domainName {
			newCVEs = append(newCVEs, cve)
		}
	}
	s.CVEs = newCVEs
}

// AddCVE adds a CVE to the state
func (s *AppState) AddCVE(cve *CVE) {
	s.CVEs = append(s.CVEs, cve)
}

// GetCVEsForDomain returns all CVEs for a specific domain
func (s *AppState) GetCVEsForDomain(domainName string) []*CVE {
	var cves []*CVE
	for _, cve := range s.CVEs {
		if cve.DomainName == domainName {
			cves = append(cves, cve)
		}
	}
	return cves
}

// ToJSON serializes the state to JSON
func (s *AppState) ToJSON() ([]byte, error) {
	s.LastSaved = time.Now()
	return json.Marshal(s)
}

// FromJSON deserializes the state from JSON
func (s *AppState) FromJSON(data []byte) error {
	return json.Unmarshal(data, s)
}
