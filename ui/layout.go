package ui

import (
	"cve-lookup/models"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// createLayout creates the grid layout (XYYZZ, XYYZZ, XAAAA, XAAAA)
func (a *App) createLayout() {
	grid := tview.NewGrid()
	grid.SetRows(1, 0, 0, 0, 0, 1)
	grid.SetColumns(0, 0, 0, 0, 0)
	grid.SetBorders(false)

	// Title at top
	grid.AddItem(a.titleText, 0, 0, 1, 5, 0, 0, false)

	// Panel X (Domain List)
	grid.AddItem(a.domainList, 1, 0, 4, 1, 0, 0, true)

	// Panel Y (Domain Info)
	grid.AddItem(a.domainInfo, 1, 1, 2, 2, 0, 0, false)

	// Panel Z (CVE List)
	grid.AddItem(a.cveList, 1, 3, 2, 2, 0, 0, false)

	// Panel A (Nmap Logs)
	grid.AddItem(a.nmapLog, 3, 1, 2, 4, 0, 0, false)

	// Help text at bottom
	grid.AddItem(a.helpText, 5, 0, 1, 5, 0, 0, false)

	a.grid = grid
}

// setupCallbacks sets up event callbacks
func (a *App) setupCallbacks() {
	// Domain selection callback will be set up in Run() after state is loaded
	// to avoid deadlock during initialization

	// CVE checker callbacks
	a.cveChecker.SetLogCallback(func(level, message string) {
		// CRITICAL: Use QueueUpdateDraw to avoid blocking the scan
		a.app.QueueUpdateDraw(func() {
			a.nmapLog.Log(level, message)
		})
	})

	a.cveChecker.SetCVEFoundCallback(func(cve *models.CVE) {
		// CRITICAL: Use QueueUpdateDraw to avoid blocking the scan
		a.app.QueueUpdateDraw(func() {
			a.cveList.AddCVE(cve)
		})
	})

	// Nmap scanner callback
	a.nmapScanner.SetLogCallback(func(level, message string) {
		// CRITICAL: Use QueueUpdateDraw to avoid blocking the scan
		a.app.QueueUpdateDraw(func() {
			a.nmapLog.Log(level, message)
		})
	})
}

// setupKeyboard sets up keyboard shortcuts
func (a *App) setupKeyboard() {
	a.grid.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		switch event.Key() {
		case tcell.KeyRune:
			switch event.Rune() {
			case 'q':
				a.quit()
				return nil
			case 'a':
				a.addDomain()
				return nil
			case 'd':
				a.deleteDomain()
				return nil
			case 'c':
				a.checkCVE()
				return nil
			case 'i':
				a.cveList.ScrollUp()
				return nil
			case 'k':
				a.cveList.ScrollDown()
				return nil
			}
		case tcell.KeyTab:
			a.cycleFocus()
			return nil
		}
		return event
	})
}

// cycleFocus cycles through focusable elements
func (a *App) cycleFocus() {
	a.focusIndex = (a.focusIndex + 1) % len(a.focusables)
	a.app.SetFocus(a.focusables[a.focusIndex])
}
