package panels

import (
	"cve-lookup/utils"

	"github.com/rivo/tview"
)

// DomainInfoPanel represents the domain info panel (Panel Y)
type DomainInfoPanel struct {
	*tview.TextView
	builder *utils.DetailPanelBuilder
}

// NewDomainInfoPanel creates a new domain info panel
func NewDomainInfoPanel() *DomainInfoPanel {
	textView := tview.NewTextView()
	textView.SetBorder(true)
	textView.SetTitle(" Domain Info ")
	textView.SetDynamicColors(true)
	textView.SetScrollable(true)
	textView.SetWordWrap(true)

	panel := &DomainInfoPanel{
		TextView: textView,
		builder:  utils.NewDetailPanelBuilder(),
	}

	panel.Clear()
	return panel
}

// UpdateDetails updates the panel with new data
func (p *DomainInfoPanel) UpdateDetails(data map[string]string) {
	p.Clear()
	content := p.builder.Build(data)
	p.SetText(content)
}

// Clear clears the panel
func (p *DomainInfoPanel) Clear() {
	p.SetText("[gray]Select a domain to view details[white]")
}
