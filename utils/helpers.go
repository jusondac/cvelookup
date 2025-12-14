package utils

import (
	"fmt"
	"time"
)

// FormatTimestamp formats a timestamp for display
func FormatTimestamp(t time.Time) string {
	if t.IsZero() {
		return "Never"
	}
	return t.Format("2006-01-02 15:04:05")
}

// FormatDuration formats a duration in human-readable format
func FormatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	} else if d < time.Hour {
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	}
	return fmt.Sprintf("%.1f hours", d.Hours())
}

// TruncateString truncates a string to a maximum length
func TruncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

// ColorByLevel returns a color string based on log level
func ColorByLevel(level string) string {
	switch level {
	case "ERROR", "CRITICAL":
		return "red"
	case "WARNING":
		return "yellow"
	case "INFO":
		return "green"
	case "DEBUG":
		return "gray"
	default:
		return "white"
	}
}
