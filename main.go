package main

import (
	"cve-lookup/handlers"
	"cve-lookup/models"
	"cve-lookup/panels"
	"fmt"
	"os"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// App represents the main application
type App struct {
	app  *tview.Application
	grid *tview.Grid

	// Panels
	domainList *panels.DomainListPanel
	domainInfo *panels.DomainInfoPanel
	cveList    *panels.CVEListPanel
	nmapLog    *panels.NmapLogPanel
	helpText   *tview.TextView
	titleText  *tview.TextView

	// Handlers
	stateManager  *handlers.StateManager
	domainHandler *handlers.DomainHandler
	cveChecker    *handlers.CVEChecker
	nmapScanner   *handlers.NmapScanner

	// State
	focusIndex int
	focusables []tview.Primitive
}

// NewApp creates a new application instance
func NewApp() *App {
	application := tview.NewApplication()

	// Initialize state manager with default password
	stateManager := handlers.NewStateManager("default-password-change-me")

	// Initialize handlers
	domainHandler := handlers.NewDomainHandler(stateManager)
	cveChecker := handlers.NewCVEChecker(stateManager)
	nmapScanner := handlers.NewNmapScanner()

	// Initialize panels
	domainList := panels.NewDomainListPanel()
	domainInfo := panels.NewDomainInfoPanel()
	cveList := panels.NewCVEListPanel()
	nmapLog := panels.NewNmapLogPanel()

	// Create title text
	titleText := tview.NewTextView()
	titleText.SetTextAlign(tview.AlignCenter)
	titleText.SetText("[::b][cyan]CVE LOOKUP PANEL[::-]")
	titleText.SetDynamicColors(true)

	// Create help text
	helpText := tview.NewTextView()
	helpText.SetTextAlign(tview.AlignCenter)
	helpText.SetText("[yellow]a[white]:Add Domain | [yellow]c[white]:Check CVE | [yellow]↑/↓[white]:Navigate | [yellow]Tab[white]:Switch Panel | [yellow]i/k[white]:CVE Up/Down | [yellow]q[white]:Quit")
	helpText.SetDynamicColors(true)

	app := &App{
		app:           application,
		domainList:    domainList,
		domainInfo:    domainInfo,
		cveList:       cveList,
		nmapLog:       nmapLog,
		helpText:      helpText,
		titleText:     titleText,
		stateManager:  stateManager,
		domainHandler: domainHandler,
		cveChecker:    cveChecker,
		nmapScanner:   nmapScanner,
		focusIndex:    0,
	}

	// Setup focusable elements
	app.focusables = []tview.Primitive{
		domainList,
		domainInfo,
		cveList,
		nmapLog,
	}

	// Setup callbacks
	app.setupCallbacks()

	// Create grid layout
	app.createLayout()

	// Setup keyboard shortcuts
	app.setupKeyboard()

	return app
}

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
	// Domain selection callback
	a.domainList.SetOnSelect(func(index int, domain *models.Domain) {
		a.onDomainSelected(domain)
	})

	// CVE checker callbacks
	a.cveChecker.SetLogCallback(func(level, message string) {
		a.nmapLog.Log(level, message)
	})

	a.cveChecker.SetCVEFoundCallback(func(cve *models.CVE) {
		a.cveList.AddCVE(cve)
		a.app.Draw()
	})

	// Nmap scanner callback
	a.nmapScanner.SetLogCallback(func(level, message string) {
		a.nmapLog.Log(level, message)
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

// onDomainSelected handles domain selection
func (a *App) onDomainSelected(domain *models.Domain) {
	a.domainInfo.UpdateDetails(domain.GetInfo())
	cves := a.stateManager.GetCVEsForDomain(domain.Name)
	a.cveList.SetCVEs(cves)
	a.app.Draw()
}

// addDomain shows a form to add a new domain
func (a *App) addDomain() {
	form := tview.NewForm()
	form.SetBorder(true)
	form.SetTitle(" Add New Domain ")
	form.SetTitleAlign(tview.AlignCenter)

	var domainName string

	form.AddInputField("Domain Name", "", 40, nil, func(text string) {
		domainName = text
	})

	form.AddButton("Add", func() {
		// Capture input immediately
		inputName := domainName
		
		// Close modal IMMEDIATELY - never block the UI thread
		a.app.SetRoot(a.grid, true)
		a.app.SetFocus(a.domainList)
		
		// All logic runs in background goroutine
		go func() {
			// Validate input
			if inputName == "" {
				a.app.QueueUpdateDraw(func() {
					a.nmapLog.LogWarning("Domain name cannot be empty")
				})
				return
			}
			
			// Add domain (this touches state, do it in goroutine)
			domain, err := a.domainHandler.AddDomain(inputName)
			if err != nil {
				a.app.QueueUpdateDraw(func() {
					a.nmapLog.LogError(fmt.Sprintf("Failed to add domain: %s", err))
				})
				return
			}
			
			// Queue minimal UI update
			a.app.QueueUpdateDraw(func() {
				a.domainList.AddDomain(domain)
				a.nmapLog.LogInfo(fmt.Sprintf("Added domain: %s", inputName))
			})
			
			// Save state (I/O operation, keep in goroutine)
			if err := a.stateManager.Save(); err != nil {
				a.app.QueueUpdateDraw(func() {
					a.nmapLog.LogError(fmt.Sprintf("Failed to save state: %s", err))
				})
			} else {
				a.app.QueueUpdateDraw(func() {
					a.nmapLog.LogInfo("State saved successfully")
				})
			}
			
			// Resolve domain IP (network-like operation)
			a.domainHandler.ResolveDomain(domain)
			
			// Queue UI update for resolved IP
			a.app.QueueUpdateDraw(func() {
				// Find and update domain
				domains := a.domainList.GetDomains()
				for i, d := range domains {
					if d.Name == domain.Name {
						a.domainList.UpdateDomain(i, domain)
						
						// Update info panel if this domain is selected
						selected, _ := a.domainList.GetSelected()
						if selected != nil && selected.Name == domain.Name {
							a.domainInfo.UpdateDetails(domain.GetInfo())
						}
						break
					}
				}
			})
			
			// Save state again after IP resolution (I/O)
			if err := a.stateManager.Save(); err != nil {
				a.app.QueueUpdateDraw(func() {
					a.nmapLog.LogError(fmt.Sprintf("Failed to save state after IP resolution: %s", err))
				})
			} else {
				a.app.QueueUpdateDraw(func() {
					a.nmapLog.LogInfo(fmt.Sprintf("Updated state with IP for %s", domain.Name))
				})
			}
		}()
	})

	form.AddButton("Cancel", func() {
		a.app.SetRoot(a.grid, true)
		a.app.SetFocus(a.domainList)
	})

	// Remove input capture from form to allow normal typing
	form.SetInputCapture(nil)

	a.app.SetRoot(form, true)
	a.app.SetFocus(form)
}

// checkCVE initiates CVE check for selected domain
func (a *App) checkCVE() {
	domain, _ := a.domainList.GetSelected()
	if domain == nil {
		a.nmapLog.LogWarning("No domain selected")
		return
	}

	a.nmapLog.LogInfo(fmt.Sprintf("Initiating security scan for %s", domain.Name))

	go func() {
		a.domainHandler.UpdateDomainStatus(domain, "scanning")
		a.app.QueueUpdateDraw(func() {
			a.domainList.UpdateDomain(a.domainList.GetCurrentItem(), domain)
		})

		a.nmapScanner.ScanDomain(domain)
		a.cveChecker.CheckDomain(domain)

		a.domainHandler.UpdateDomainStatus(domain, "active")
		a.app.QueueUpdateDraw(func() {
			a.domainList.UpdateDomain(a.domainList.GetCurrentItem(), domain)
			cves := a.stateManager.GetCVEsForDomain(domain.Name)
			a.cveList.SetCVEs(cves)
			a.domainInfo.UpdateDetails(domain.GetInfo())
		})

		if err := a.stateManager.Save(); err != nil {
			a.nmapLog.LogError(fmt.Sprintf("Failed to save state: %s", err))
		}
	}()
}

// cycleFocus cycles through focusable elements
func (a *App) cycleFocus() {
	a.focusIndex = (a.focusIndex + 1) % len(a.focusables)
	a.app.SetFocus(a.focusables[a.focusIndex])
}

// quit saves state and exits the application
func (a *App) quit() {
	if err := a.stateManager.Save(); err != nil {
		a.nmapLog.LogError(fmt.Sprintf("Failed to save state: %s", err))
	}
	a.app.Stop()
}

// loadState loads the saved state
func (a *App) loadState() {
	err := a.stateManager.Load()
	if err != nil {
		a.nmapLog.LogWarning(fmt.Sprintf("Failed to load state: %s", err))
		a.nmapLog.LogInfo("Starting with fresh state")
		return
	}

	domains := a.stateManager.GetDomains()
	a.domainList.SetDomains(domains)

	if len(domains) > 0 {
		a.domainList.SetCurrentItem(0)
		a.onDomainSelected(domains[0])
	}

	a.nmapLog.LogInfo(fmt.Sprintf("Loaded %d domains from saved state", len(domains)))
}

// Run starts the application
func (a *App) Run() error {
	a.loadState()
	a.app.SetFocus(a.domainList)
	return a.app.SetRoot(a.grid, true).EnableMouse(true).Run()
}

func main() {
	app := NewApp()

	if err := app.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
