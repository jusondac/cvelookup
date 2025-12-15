package ui

import (
	"cve-lookup/models"
	"fmt"

	"github.com/rivo/tview"
)

// onDomainSelected handles domain selection
func (a *App) onDomainSelected(domain *models.Domain) {
	// CRITICAL: This can be called from callbacks - must be non-blocking
	// Use QueueUpdateDraw to ensure atomic updates and prevent recursion
	if domain != nil {
		a.app.QueueUpdateDraw(func() {
			a.domainInfo.UpdateDetails(domain.GetInfo())
			cves := a.stateManager.GetCVEsForDomain(domain.Name)
			a.cveList.SetCVEs(cves)
		})
	}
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
		// Capture domain name
		inputName := domainName

		// CRITICAL: Disable all callbacks immediately to prevent retention
		form.SetInputCapture(nil)

		// ACTION 1: Detach modal from root layout (synchronous)
		a.app.SetRoot(a.grid, true)

		// ACTION 2: Set focus to domain list (synchronous)
		a.app.SetFocus(a.domainList)

		// ACTION 3: Launch detached goroutine and return immediately
		go a.processAddDomainAsync(inputName)

		// Handler exits here in constant time - event loop regains control
	})

	form.AddButton("Cancel", func() {
		// Disable callbacks before teardown
		form.SetInputCapture(nil)

		// Detach and refocus synchronously
		a.app.SetRoot(a.grid, true)
		a.app.SetFocus(a.domainList)

		// Return immediately
	})

	form.SetInputCapture(nil)
	a.app.SetRoot(form, true)
	a.app.SetFocus(form)
}

// deleteDomain shows a confirmation modal to delete the selected domain
func (a *App) deleteDomain() {
	domain, _ := a.domainList.GetSelected()
	if domain == nil {
		a.app.QueueUpdateDraw(func() {
			a.nmapLog.LogWarning("No domain selected for deletion")
		})
		return
	}

	modal := tview.NewModal()
	modal.SetText(fmt.Sprintf("Are you sure you want to delete %s?", domain.Name))
	modal.AddButtons([]string{"Delete", "Cancel"})
	modal.SetDoneFunc(func(buttonIndex int, buttonLabel string) {
		if buttonLabel == "Delete" {
			// Perform deletion
			err := a.domainHandler.DeleteDomain(domain.Name)
			if err != nil {
				a.nmapLog.LogError(fmt.Sprintf("Failed to delete domain: %s", err))
			} else {
				a.domainList.RemoveDomain(domain.Name)
				a.nmapLog.LogInfo(fmt.Sprintf("Deleted domain: %s", domain.Name))

				// Clear info panel if list is empty
				if len(a.domainList.GetDomains()) == 0 {
					a.domainInfo.Clear()
					a.cveList.Clear()
				}

				// Save state
				go a.stateManager.Save()
			}
		}
		a.app.SetRoot(a.grid, true)
		a.app.SetFocus(a.domainList)
	})

	a.app.SetRoot(modal, false)
}

// checkCVE initiates CVE check for selected domain
// CRITICAL: This function returns immediately - all work happens in detached goroutine
func (a *App) checkCVE() {
	// Capture domain immediately (avoid race conditions with UI updates)
	domain, _ := a.domainList.GetSelected()
	if domain == nil {
		a.app.QueueUpdateDraw(func() {
			a.nmapLog.LogWarning("No domain selected")
		})
		return
	}

	a.triggerScan(domain)
}
