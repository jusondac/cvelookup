package handlers

import (
	"cve-lookup/models"
	"fmt"
	"net"
)

// DomainHandler handles domain-related operations
type DomainHandler struct {
	stateManager *StateManager
}

// NewDomainHandler creates a new domain handler
func NewDomainHandler(stateManager *StateManager) *DomainHandler {
	return &DomainHandler{
		stateManager: stateManager,
	}
}

// AddDomain adds a new domain
func (dh *DomainHandler) AddDomain(name string) (*models.Domain, error) {
	// Validate domain name
	if name == "" {
		return nil, fmt.Errorf("domain name cannot be empty")
	}

	// Check if domain already exists
	for _, domain := range dh.stateManager.GetDomains() {
		if domain.Name == name {
			return nil, fmt.Errorf("domain %s already exists", name)
		}
	}

	// Create new domain
	domain := models.NewDomain(name)
	dh.stateManager.AddDomain(domain)

	return domain, nil
}

// DeleteDomain deletes a domain
func (dh *DomainHandler) DeleteDomain(name string) error {
	dh.stateManager.DeleteDomain(name)
	return nil
}

// ValidateDomain validates a domain name format
func (dh *DomainHandler) ValidateDomain(name string) bool {
	// Simple validation - in production, use proper domain validation
	return len(name) > 0 && len(name) <= 253
}

// ResolveDomain resolves a domain to IP
func (dh *DomainHandler) ResolveDomain(domain *models.Domain) error {
	ips, err := net.LookupHost(domain.Name)
	if err != nil {
		return fmt.Errorf("failed to resolve domain: %w", err)
	}

	if len(ips) == 0 {
		return fmt.Errorf("no IP addresses found for domain")
	}

	// Use the first IP
	domain.Lock()
	domain.IP = ips[0]
	domain.Unlock()

	return nil
}

// GetDomains returns all domains
func (dh *DomainHandler) GetDomains() []*models.Domain {
	return dh.stateManager.GetDomains()
}

// UpdateDomainStatus updates a domain's status
func (dh *DomainHandler) UpdateDomainStatus(domain *models.Domain, status string) {
	domain.Lock()
	domain.Status = status
	domain.Unlock()

	// Find and update the domain in state
	for i, d := range dh.stateManager.GetDomains() {
		if d.Name == domain.Name {
			dh.stateManager.UpdateDomain(i, domain)
			break
		}
	}
}
