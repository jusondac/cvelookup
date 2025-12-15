package panels

import (
	"cve-lookup/models"
	"fmt"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// CVEListPanel represents the CVE list panel (Panel Z)
type CVEListPanel struct {
	*tview.Table
	cves          []*models.CVE
	selectedIndex int
	updating      bool // Flag to prevent callback loops during refresh
}

// NewCVEListPanel creates a new CVE list panel
func NewCVEListPanel() *CVEListPanel {
	table := tview.NewTable()
	table.SetBorder(true)
	table.SetTitle(" CVE List ")
	table.SetSelectable(true, false)
	table.SetFixed(1, 0)

	panel := &CVEListPanel{
		Table:         table,
		cves:          make([]*models.CVE, 0),
		selectedIndex: 0,
	}

	panel.setupHeader()
	panel.Clear()
	return panel
}

// setupHeader sets up the table header
func (p *CVEListPanel) setupHeader() {
	headers := []string{"ID", "Severity", "Port", "Service"}
	for i, header := range headers {
		cell := tview.NewTableCell(header)
		cell.SetTextColor(tcell.ColorYellow)
		cell.SetAlign(tview.AlignCenter)
		cell.SetExpansion(1)
		cell.SetSelectable(false)
		p.SetCell(0, i, cell)
	}
}

// AddCVE adds a CVE to the list
func (p *CVEListPanel) AddCVE(cve *models.CVE) {
	p.cves = append(p.cves, cve)
	p.refresh()
}

// SetCVEs sets the entire CVE list
func (p *CVEListPanel) SetCVEs(cves []*models.CVE) {
	p.cves = cves
	p.refresh()
}

// Clear clears the CVE list
func (p *CVEListPanel) Clear() {
	p.cves = make([]*models.CVE, 0)
	p.refresh()
}

// refresh updates the table display
func (p *CVEListPanel) refresh() {
	// CRITICAL: Set flag to prevent any callbacks during refresh
	p.updating = true

	p.Table.Clear()
	p.setupHeader()

	if len(p.cves) == 0 {
		cell := tview.NewTableCell("[gray]No CVEs found[white]")
		cell.SetAlign(tview.AlignCenter)
		cell.SetExpansion(4)
		p.SetCell(1, 0, cell)
		p.updating = false
		return
	}

	for i, cve := range p.cves {
		row := i + 1

		idCell := tview.NewTableCell(cve.ID)
		idCell.SetExpansion(1)
		idCell.SetTextColor(tcell.ColorWhite)
		p.SetCell(row, 0, idCell)

		severityColor := getSeverityColor(cve.Severity)
		severityCell := tview.NewTableCell(cve.Severity)
		severityCell.SetExpansion(1)
		severityCell.SetTextColor(severityColor)
		severityCell.SetAlign(tview.AlignCenter)
		p.SetCell(row, 1, severityCell)

		portCell := tview.NewTableCell(cve.Port)
		portCell.SetExpansion(1)
		portCell.SetAlign(tview.AlignCenter)
		p.SetCell(row, 2, portCell)

		serviceCell := tview.NewTableCell(cve.Service)
		serviceCell.SetExpansion(1)
		p.SetCell(row, 3, serviceCell)
	}

	// CRITICAL: Clear flag AFTER all operations complete
	p.updating = false
}

// ScrollUp scrolls the selection up
func (p *CVEListPanel) ScrollUp() {
	row, _ := p.GetSelection()
	if row > 1 {
		p.Select(row-1, 0)
	}
}

// ScrollDown scrolls the selection down
func (p *CVEListPanel) ScrollDown() {
	row, _ := p.GetSelection()
	if row < len(p.cves) {
		p.Select(row+1, 0)
	}
}

// getSeverityColor returns the tcell color for a severity level
func getSeverityColor(severity string) tcell.Color {
	switch severity {
	case "critical":
		return tcell.ColorRed
	case "high":
		return tcell.ColorOrange
	case "medium":
		return tcell.ColorYellow
	case "low":
		return tcell.ColorGreen
	default:
		return tcell.ColorWhite
	}
}

// GetCount returns the number of CVEs
func (p *CVEListPanel) GetCount() int {
	return len(p.cves)
}

// GetCVEs returns all CVEs
func (p *CVEListPanel) GetCVEs() []*models.CVE {
	return p.cves
}

// GetSelected returns the currently selected CVE
func (p *CVEListPanel) GetSelected() *models.CVE {
	row, _ := p.GetSelection()
	index := row - 1
	if index >= 0 && index < len(p.cves) {
		return p.cves[index]
	}
	return nil
}

// FormatCVEInfo formats CVE information for display
func (p *CVEListPanel) FormatCVEInfo(cve *models.CVE) string {
	return fmt.Sprintf(
		"[yellow]CVE ID:[white] %s\n[yellow]Severity:[%s] %s\n[yellow]Port:[white] %s\n[yellow]Service:[white] %s\n[yellow]Description:[white] %s",
		cve.ID,
		cve.GetSeverityColor(),
		cve.Severity,
		cve.Port,
		cve.Service,
		cve.Description,
	)
}
