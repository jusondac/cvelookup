package ui

import (
	"context"
	"cve-lookup/models"
	"fmt"
	"time"
)

// processAddDomainAsync handles all domain adding logic in a detached goroutine with context timeout
// CRITICAL: This function runs in a separate goroutine and MUST NOT block the UI thread
func (a *App) processAddDomainAsync(name string) {
	// Create context with timeout for all operations
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Validation - no blocking, constant time
	if name == "" {
		a.app.QueueUpdateDraw(func() {
			a.nmapLog.LogWarning("Domain name cannot be empty")
		})
		return
	}

	// Domain creation - no blocking, constant time
	domain, err := a.domainHandler.AddDomain(name)
	if err != nil {
		a.app.QueueUpdateDraw(func() {
			a.nmapLog.LogError(fmt.Sprintf("Failed to add domain: %s", err))
		})
		return
	}

	// Atomic UI update: Add domain to list
	a.app.QueueUpdateDraw(func() {
		a.domainList.AddDomain(domain)
		a.nmapLog.LogInfo(fmt.Sprintf("Added domain: %s", name))
	})

	// DNS resolution with context timeout (blocking operation in goroutine)
	resolveCtx, resolveCancel := context.WithTimeout(ctx, 5*time.Second)
	defer resolveCancel()

	resolveDone := make(chan error, 1)
	go func() {
		resolveDone <- a.domainHandler.ResolveDomain(domain)
	}()

	select {
	case err := <-resolveDone:
		if err != nil {
			a.app.QueueUpdateDraw(func() {
				a.nmapLog.LogError(fmt.Sprintf("DNS resolution failed: %s", err))
			})
		} else {
			// Atomic UI update: Update domain with resolved IP
			a.app.QueueUpdateDraw(func() {
				allDomains := a.domainList.GetDomains()
				for i, d := range allDomains {
					if d.Name == domain.Name {
						a.domainList.UpdateDomain(i, domain)
						a.nmapLog.LogInfo(fmt.Sprintf("IP resolved: %s", domain.IP))
						break
					}
				}
			})
		}
	case <-resolveCtx.Done():
		a.app.QueueUpdateDraw(func() {
			a.nmapLog.LogError("DNS resolution timeout")
		})
		return
	}

	// Storage write with context timeout (blocking I/O in goroutine)
	saveCtx, saveCancel := context.WithTimeout(ctx, 3*time.Second)
	defer saveCancel()

	saveDone := make(chan error, 1)
	go func() {
		saveDone <- a.stateManager.Save()
	}()

	select {
	case err := <-saveDone:
		if err != nil {
			a.app.QueueUpdateDraw(func() {
				a.nmapLog.LogError(fmt.Sprintf("Failed to save state: %s", err))
			})
		}
	case <-saveCtx.Done():
		a.app.QueueUpdateDraw(func() {
			a.nmapLog.LogError("State save timeout")
		})
	}

	// No references to modal form remain - all work completed in detached goroutine

	// Trigger automatic scan
	a.triggerScan(domain)
}

// triggerScan initiates a scan for a specific domain
func (a *App) triggerScan(domain *models.Domain) {
	// Check if scan is already running (non-blocking check)
	a.scanMutex.Lock()
	if a.scanActive {
		a.scanMutex.Unlock()
		a.app.QueueUpdateDraw(func() {
			a.nmapLog.LogWarning("Scan already in progress - please wait")
		})
		return
	}
	a.scanActive = true
	a.scanMutex.Unlock()

	// Find domain index
	var domainIndex int = -1
	domains := a.domainList.GetDomains()
	for i, d := range domains {
		if d.Name == domain.Name {
			domainIndex = i
			break
		}
	}

	if domainIndex == -1 {
		a.scanMutex.Lock()
		a.scanActive = false
		a.scanMutex.Unlock()
		return
	}

	// Log initiation
	a.app.QueueUpdateDraw(func() {
		a.nmapLog.LogInfo(fmt.Sprintf("Initiating security scan for %s", domain.Name))
	})

	// Launch detached goroutine
	go a.processCVECheckAsync(domain, domainIndex)
}

// processCVECheckAsync handles all CVE checking logic in a detached goroutine with context timeouts
// CRITICAL: This function runs in a separate goroutine and MUST NOT block the UI thread
func (a *App) processCVECheckAsync(domain *models.Domain, domainIndex int) {
	// Ensure scan flag is reset when done
	defer func() {
		a.scanMutex.Lock()
		a.scanActive = false
		a.scanMutex.Unlock()
	}()

	// Create context with timeout for entire scan operation
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Second)
	defer cancel()

	// Update status to scanning - atomic UI update
	a.domainHandler.UpdateDomainStatus(domain, "scanning")
	a.app.QueueUpdateDraw(func() {
		a.domainList.UpdateDomain(domainIndex, domain)
	})

	// Nmap scan with context timeout (blocking operation in goroutine)
	nmapCtx, nmapCancel := context.WithTimeout(ctx, 540*time.Second)
	defer nmapCancel()

	nmapDone := make(chan error, 1)
	go func() {
		nmapDone <- a.nmapScanner.ScanDomain(domain)
	}()

	select {
	case err := <-nmapDone:
		if err != nil {
			a.app.QueueUpdateDraw(func() {
				a.nmapLog.LogError(fmt.Sprintf("Nmap scan failed: %s", err))
			})
		}
	case <-nmapCtx.Done():
		a.app.QueueUpdateDraw(func() {
			a.nmapLog.LogError("Nmap scan timeout")
		})
		// Continue to CVE check even if nmap times out
	}

	// CVE check with context timeout (blocking operation in goroutine)
	cveCtx, cveCancel := context.WithTimeout(ctx, 30*time.Second)
	defer cveCancel()

	cveDone := make(chan error, 1)
	go func() {
		cveDone <- a.cveChecker.CheckDomain(domain)
	}()

	select {
	case err := <-cveDone:
		if err != nil {
			a.app.QueueUpdateDraw(func() {
				a.nmapLog.LogError(fmt.Sprintf("CVE check failed: %s", err))
			})
		}
	case <-cveCtx.Done():
		a.app.QueueUpdateDraw(func() {
			a.nmapLog.LogError("CVE check timeout")
		})
	}

	// Update domain status to active
	a.domainHandler.UpdateDomainStatus(domain, "active")

	// Atomic UI update: Update all panels with results
	a.app.QueueUpdateDraw(func() {
		a.domainList.UpdateDomain(domainIndex, domain)
		cves := a.stateManager.GetCVEsForDomain(domain.Name)
		a.cveList.SetCVEs(cves)
		a.domainInfo.UpdateDetails(domain.GetInfo())
	})

	// Storage write with context timeout (blocking I/O in goroutine)
	saveCtx, saveCancel := context.WithTimeout(ctx, 3*time.Second)
	defer saveCancel()

	saveDone := make(chan error, 1)
	go func() {
		saveDone <- a.stateManager.Save()
	}()

	select {
	case err := <-saveDone:
		if err != nil {
			a.app.QueueUpdateDraw(func() {
				a.nmapLog.LogError(fmt.Sprintf("Failed to save state: %s", err))
			})
		}
	case <-saveCtx.Done():
		a.app.QueueUpdateDraw(func() {
			a.nmapLog.LogError("State save timeout")
		})
	}

	// All scan operations completed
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
		// Direct update during initialization (before event loop starts)
		a.domainInfo.UpdateDetails(domains[0].GetInfo())
		cves := a.stateManager.GetCVEsForDomain(domains[0].Name)
		a.cveList.SetCVEs(cves)
	}

	a.nmapLog.LogInfo(fmt.Sprintf("Loaded %d domains from saved state", len(domains)))
}
