package ui

import (
	"context"
	"cve-lookup/handlers"
	"cve-lookup/models"
	"cve-lookup/panels"
	"fmt"
	"sync"
	"time"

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

	// Concurrency control
	scanMutex  sync.Mutex // Protects concurrent scan operations
	scanActive bool       // Tracks if a scan is currently running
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
	helpText.SetText("[yellow]a[white]:Add Domain | [yellow]d[white]:Delete Domain | [yellow]c[white]:Check CVE | [yellow]↑/↓[white]:Navigate | [yellow]Tab[white]:Switch Panel | [yellow]i/k[white]:CVE Up/Down | [yellow]q[white]:Quit")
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

// Run starts the application
func (a *App) Run() error {
	// Load state first
	a.loadState()

	// CRITICAL: Set up domain selection callback AFTER loadState to avoid deadlock
	// during initialization (QueueUpdateDraw requires event loop to be running)
	a.domainList.SetOnSelect(func(index int, domain *models.Domain) {
		go a.onDomainSelected(domain)
	})

	a.app.SetFocus(a.domainList)
	return a.app.SetRoot(a.grid, true).EnableMouse(true).Run()
}

// quit saves state and exits the application
func (a *App) quit() {
	// Save state asynchronously to avoid blocking UI thread on exit
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		saveDone := make(chan error, 1)
		go func() {
			saveDone <- a.stateManager.Save()
		}()

		select {
		case err := <-saveDone:
			if err != nil {
				// Best effort logging - app is exiting anyway
				a.app.QueueUpdateDraw(func() {
					a.nmapLog.LogError(fmt.Sprintf("Failed to save state: %s", err))
				})
			}
		case <-ctx.Done():
			// Timeout - exit anyway
		}
	}()

	// Stop application immediately
	a.app.Stop()
}
