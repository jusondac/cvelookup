package utils

import (
	"fmt"
	"strings"
)

// DetailPanelBuilder builds formatted detail panel content
type DetailPanelBuilder struct {
	builder strings.Builder
}

// NewDetailPanelBuilder creates a new detail panel builder
func NewDetailPanelBuilder() *DetailPanelBuilder {
	return &DetailPanelBuilder{}
}

// Build creates formatted content from key-value data
func (b *DetailPanelBuilder) Build(data map[string]string) string {
	b.builder.Reset()
	
	if len(data) == 0 {
		return "No data available"
	}
	
	// Find the longest key for alignment
	maxKeyLen := 0
	for key := range data {
		if len(key) > maxKeyLen {
			maxKeyLen = len(key)
		}
	}
	
	// Build formatted output
	for key, value := range data {
		padding := strings.Repeat(" ", maxKeyLen-len(key))
		b.builder.WriteString(fmt.Sprintf("[yellow]%s%s:[white] %s\n", key, padding, value))
	}
	
	return b.builder.String()
}

// BuildWithTitle creates formatted content with a title
func (b *DetailPanelBuilder) BuildWithTitle(title string, data map[string]string) string {
	b.builder.Reset()
	
	b.builder.WriteString(fmt.Sprintf("[::b][cyan]%s[::-]\n\n", title))
	
	if len(data) == 0 {
		b.builder.WriteString("[gray]No data available[white]")
		return b.builder.String()
	}
	
	// Find the longest key for alignment
	maxKeyLen := 0
	for key := range data {
		if len(key) > maxKeyLen {
			maxKeyLen = len(key)
		}
	}
	
	// Build formatted output
	for key, value := range data {
		padding := strings.Repeat(" ", maxKeyLen-len(key))
		b.builder.WriteString(fmt.Sprintf("[yellow]%s%s:[white] %s\n", key, padding, value))
	}
	
	return b.builder.String()
}
