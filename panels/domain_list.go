package panels

import (
	"cve-lookup/models"

	"github.com/rivo/tview"
)

// DomainListPanel represents the domain list (Panel X)
type DomainListPanel struct {
	*tview.List
	domains  []*models.Domain
	onSelect func(int, *models.Domain)
	updating bool // Flag to prevent callback loops
}

// NewDomainListPanel creates a new domain list panel
func NewDomainListPanel() *DomainListPanel {
	list := tview.NewList()
	list.SetBorder(true)
	list.SetTitle(" Domains ")
	list.ShowSecondaryText(false)
	// Set selected item color
	list.SetSelectedTextColor(tview.Styles.PrimaryTextColor)
	list.SetSelectedBackgroundColor(tview.Styles.ContrastBackgroundColor)

	panel := &DomainListPanel{
		List:    list,
		domains: make([]*models.Domain, 0),
	}

	return panel
}

// SetOnSelect sets the selection callback
func (p *DomainListPanel) SetOnSelect(callback func(int, *models.Domain)) {
	p.onSelect = callback

	// CRITICAL: Guard callbacks to prevent recursion during refresh
	p.List.SetSelectedFunc(func(index int, mainText string, secondaryText string, shortcut rune) {
		if p.updating {
			return // Skip callback during refresh
		}
		if index >= 0 && index < len(p.domains) {
			callback(index, p.domains[index])
		}
	})

	p.List.SetChangedFunc(func(index int, mainText string, secondaryText string, shortcut rune) {
		if p.updating {
			return // Skip callback during refresh
		}
		if index >= 0 && index < len(p.domains) {
			callback(index, p.domains[index])
		}
	})
}

// AddDomain adds a domain to the list
func (p *DomainListPanel) AddDomain(domain *models.Domain) {
	p.domains = append(p.domains, domain)
	p.refresh()
}

// RemoveDomain removes a domain from the list
func (p *DomainListPanel) RemoveDomain(domainName string) {
	for i, d := range p.domains {
		if d.Name == domainName {
			p.domains = append(p.domains[:i], p.domains[i+1:]...)
			break
		}
	}
	p.refresh()
}

// SetDomains sets the entire domain list
func (p *DomainListPanel) SetDomains(domains []*models.Domain) {
	p.domains = domains
	p.refresh()
}

// GetDomains returns all domains
func (p *DomainListPanel) GetDomains() []*models.Domain {
	return p.domains
}

// GetSelected returns the currently selected domain
func (p *DomainListPanel) GetSelected() (*models.Domain, int) {
	index := p.GetCurrentItem()
	if index >= 0 && index < len(p.domains) {
		return p.domains[index], index
	}
	return nil, -1
}

// refresh updates the list display
func (p *DomainListPanel) refresh() {
	// CRITICAL: Set flag to prevent callbacks during refresh
	p.updating = true

	// Save current selection
	currentIndex := p.GetCurrentItem()

	p.List.Clear()

	for _, domain := range p.domains {
		domain.Lock()
		status := domain.Status
		name := domain.Name
		domain.Unlock()

		statusIcon := "●"
		color := "green"

		switch status {
		case "scanning":
			color = "yellow"
		case "error":
			color = "red"
		}

		text := "[" + color + "]" + statusIcon + "[white] " + name
		p.List.AddItem(text, "", 0, nil)
	}

	// Restore selection if valid
	if currentIndex >= 0 && currentIndex < len(p.domains) {
		p.SetCurrentItem(currentIndex)
	}

	// CRITICAL: Clear flag AFTER all operations complete
	p.updating = false
}

// UpdateDomain updates a specific domain and refreshes the list
func (p *DomainListPanel) UpdateDomain(index int, domain *models.Domain) {
	if index >= 0 && index < len(p.domains) {
		p.domains[index] = domain
		p.refresh()
	}
}
