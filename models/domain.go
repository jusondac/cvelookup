package models

import (
	"fmt"
	"time"
)

// Domain represents a domain to be scanned
type Domain struct {
	Name        string    `json:"name"`
	IP          string    `json:"ip"`
	AddedAt     time.Time `json:"added_at"`
	LastChecked time.Time `json:"last_checked"`
	Status      string    `json:"status"` // active, scanning, error
	CVECount    int       `json:"cve_count"`
}

// NewDomain creates a new domain instance
func NewDomain(name string) *Domain {
	return &Domain{
		Name:    name,
		AddedAt: time.Now(),
		Status:  "active",
	}
}

// GetInfo returns a map of domain information for display
func (d *Domain) GetInfo() map[string]string {
	info := make(map[string]string)
	info["Domain"] = d.Name
	info["IP Address"] = d.IP
	info["Added At"] = d.AddedAt.Format("2006-01-02 15:04:05")
	info["Status"] = d.Status
	info["CVE Count"] = fmt.Sprintf("%d", d.CVECount)
	
	if !d.LastChecked.IsZero() {
		info["Last Checked"] = d.LastChecked.Format("2006-01-02 15:04:05")
	} else {
		info["Last Checked"] = "Never"
	}
	
	return info
}
