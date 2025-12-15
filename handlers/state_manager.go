package handlers

import (
	"cve-lookup/models"
	"cve-lookup/utils"
	"fmt"
	"os"
	"path/filepath"
)

// StateManager handles state persistence with encryption
type StateManager struct {
	state     *models.AppState
	encryptor *utils.Encryptor
	filePath  string
}

// NewStateManager creates a new state manager
func NewStateManager(password string) *StateManager {
	homeDir, _ := os.UserHomeDir()
	filePath := filepath.Join(homeDir, ".cve-lookup-state.enc")

	return &StateManager{
		state:     models.NewAppState(),
		encryptor: utils.NewEncryptor(password),
		filePath:  filePath,
	}
}

// GetState returns the current application state
func (sm *StateManager) GetState() *models.AppState {
	return sm.state
}

// Save encrypts and saves the state to disk
func (sm *StateManager) Save() error {
	// Serialize state to JSON
	jsonData, err := sm.state.ToJSON()
	if err != nil {
		return fmt.Errorf("failed to serialize state: %w", err)
	}

	// Encrypt the data
	encryptedData, err := sm.encryptor.Encrypt(jsonData)
	if err != nil {
		return fmt.Errorf("failed to encrypt state: %w", err)
	}

	// Write to file
	err = os.WriteFile(sm.filePath, encryptedData, 0600)
	if err != nil {
		return fmt.Errorf("failed to write state file: %w", err)
	}

	return nil
}

// Load decrypts and loads the state from disk
func (sm *StateManager) Load() error {
	// Check if file exists
	if _, err := os.Stat(sm.filePath); os.IsNotExist(err) {
		// File doesn't exist, start with new state
		return nil
	}

	// Read encrypted data
	encryptedData, err := os.ReadFile(sm.filePath)
	if err != nil {
		return fmt.Errorf("failed to read state file: %w", err)
	}

	// Decrypt the data
	jsonData, err := sm.encryptor.Decrypt(encryptedData)
	if err != nil {
		return fmt.Errorf("failed to decrypt state (wrong password?): %w", err)
	}

	// Deserialize JSON
	newState := models.NewAppState()
	err = newState.FromJSON(jsonData)
	if err != nil {
		return fmt.Errorf("failed to deserialize state: %w", err)
	}

	sm.state = newState
	return nil
}

// AddDomain adds a domain to the state
func (sm *StateManager) AddDomain(domain *models.Domain) {
	sm.state.AddDomain(domain)
}

// DeleteDomain removes a domain from the state
func (sm *StateManager) DeleteDomain(domainName string) {
	sm.state.DeleteDomain(domainName)
}

// AddCVE adds a CVE to the state
func (sm *StateManager) AddCVE(cve *models.CVE) {
	sm.state.AddCVE(cve)

	// Update CVE count for the domain
	for _, domain := range sm.state.Domains {
		if domain.Name == cve.DomainName {
			domain.Lock()
			domain.CVECount = len(sm.state.GetCVEsForDomain(domain.Name))
			domain.Unlock()
			break
		}
	}
}

// GetDomains returns all domains
func (sm *StateManager) GetDomains() []*models.Domain {
	return sm.state.Domains
}

// GetCVEsForDomain returns all CVEs for a domain
func (sm *StateManager) GetCVEsForDomain(domainName string) []*models.CVE {
	return sm.state.GetCVEsForDomain(domainName)
}

// UpdateDomain updates a domain in the state
func (sm *StateManager) UpdateDomain(index int, domain *models.Domain) {
	if index >= 0 && index < len(sm.state.Domains) {
		sm.state.Domains[index] = domain
	}
}

// SetSelectedDomain sets the currently selected domain index
func (sm *StateManager) SetSelectedDomain(index int) {
	sm.state.SelectedDomain = index
}

// GetSelectedDomain gets the currently selected domain index
func (sm *StateManager) GetSelectedDomain() int {
	return sm.state.SelectedDomain
}
