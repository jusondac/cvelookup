package panels

import (
	"fmt"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// NmapLogPanel represents the nmap log panel (Panel A)
type NmapLogPanel struct {
	*tview.TextView
	maxLines int
	lines    []string
}

// NewNmapLogPanel creates a new nmap log panel
func NewNmapLogPanel() *NmapLogPanel {
	textView := tview.NewTextView()
	textView.SetBorder(true)
	textView.SetTitle(" Nmap Logs ")
	textView.SetDynamicColors(true)
	textView.SetScrollable(true)
	// CRITICAL: Do NOT set SetChangedFunc - it causes redraw recursion
	// Auto-scrolling will be handled manually in refresh()

	panel := &NmapLogPanel{
		TextView: textView,
		maxLines: 1000,
		lines:    make([]string, 0),
	}

	panel.Log("INFO", "Nmap log panel initialized")
	return panel
}

// Log adds a log message with timestamp and level
func (p *NmapLogPanel) Log(level, message string) {
	timestamp := time.Now().Format("15:04:05")
	color := getLogColor(level)

	logLine := fmt.Sprintf("[gray]%s[white] [%s]%s[white] %s", timestamp, color, level, message)

	p.lines = append(p.lines, logLine)

	if len(p.lines) > p.maxLines {
		p.lines = p.lines[len(p.lines)-p.maxLines:]
	}

	p.refresh()
}

// LogScan logs a scan operation
func (p *NmapLogPanel) LogScan(domain, message string) {
	p.Log("SCAN", fmt.Sprintf("[%s] %s", domain, message))
}

// LogCVE logs a CVE finding
func (p *NmapLogPanel) LogCVE(cveID, domain string) {
	p.Log("CVE", fmt.Sprintf("Found %s on %s", cveID, domain))
}

// LogError logs an error
func (p *NmapLogPanel) LogError(message string) {
	p.Log("ERROR", message)
}

// LogInfo logs an informational message
func (p *NmapLogPanel) LogInfo(message string) {
	p.Log("INFO", message)
}

// LogWarning logs a warning message
func (p *NmapLogPanel) LogWarning(message string) {
	p.Log("WARNING", message)
}

// Clear clears all logs
func (p *NmapLogPanel) Clear() {
	p.lines = make([]string, 0)
	p.refresh()
}

// refresh updates the display
func (p *NmapLogPanel) refresh() {
	content := strings.Join(p.lines, "\n")
	p.SetText(content)
	// Manually scroll to end - avoids SetChangedFunc recursion
	p.ScrollToEnd()
}

// getLogColor returns the color for a log level
func getLogColor(level string) string {
	switch level {
	case "ERROR":
		return "red"
	case "WARNING":
		return "yellow"
	case "INFO":
		return "green"
	case "SCAN":
		return "cyan"
	case "CVE":
		return "orange"
	default:
		return "white"
	}
}

// SetTextColor sets the default text color
func (p *NmapLogPanel) SetTextColor(color tcell.Color) {
	p.TextView.SetTextColor(color)
}

// GetLineCount returns the number of log lines
func (p *NmapLogPanel) GetLineCount() int {
	return len(p.lines)
}
