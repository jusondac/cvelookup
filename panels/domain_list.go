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
}

// NewDomainListPanel creates a new domain list panel
func NewDomainListPanel() *DomainListPanel {
	list := tview.NewList()
	list.SetBorder(true)
	list.SetTitle(" Domains ")
	list.ShowSecondaryText(false)

	panel := &DomainListPanel{
		List:    list,
		domains: make([]*models.Domain, 0),
	}

	return panel
}

// SetOnSelect sets the selection callback
func (p *DomainListPanel) SetOnSelect(callback func(int, *models.Domain)) {
	p.onSelect = callback

	p.List.SetSelectedFunc(func(index int, mainText string, secondaryText string, shortcut rune) {
		if index >= 0 && index < len(p.domains) {
			callback(index, p.domains[index])
		}
	})

	p.List.SetChangedFunc(func(index int, mainText string, secondaryText string, shortcut rune) {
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
	p.List.Clear()

	for i, domain := range p.domains {
		statusIcon := "●"
		color := "green"

		switch domain.Status {
		case "scanning":
			color = "yellow"
		case "error":
			color = "red"
		}

		text := "[" + color + "]" + statusIcon + "[white] " + domain.Name
		p.List.AddItem(text, "", rune(i+'0'), nil)
	}
}

// UpdateDomain updates a specific domain and refreshes the list
func (p *DomainListPanel) UpdateDomain(index int, domain *models.Domain) {
	if index >= 0 && index < len(p.domains) {
		p.domains[index] = domain
		p.refresh()
	}
}
