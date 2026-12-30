package main

import (
	"bytes"
	"maps"
	"os"
	"regexp"
	"slices"
	"testing"
)

// TestDocMatchesFlags fails when the flags in doc.go differ from those of -h.
func TestDocMatchesFlags(t *testing.T) {
	doc, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatal(err)
	}
	var usage bytes.Buffer
	parseFlags([]string{"-h"}, &usage)
	documented := flagNames(`(?m)^//\t(-[a-z-]+) `, doc)
	actual := flagNames(`(?m)^  (-[a-z-]+)`, usage.Bytes())
	if len(actual) == 0 || !slices.Equal(documented, actual) {
		t.Errorf("doc.go has flags %v, the command has %v", documented, actual)
	}

	// flag prints a default after the flag, in quotes if it is text, and leaves
	// out a zero one.
	fromDoc, fromUsage := map[string]string{}, map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^//\t(-[a-z-]+) .*\(default ([^:)]+)`).FindAllSubmatch(doc, -1) {
		if value := string(m[2]); value != "0" {
			fromDoc[string(m[1])] = value
		}
	}
	for _, m := range regexp.MustCompile(`(?m)^  (-[a-z-]+).*\n.*\(default "?([^")]+)"?\)$`).FindAllSubmatch(usage.Bytes(), -1) {
		fromUsage[string(m[1])] = string(m[2])
	}
	if len(fromUsage) == 0 || !maps.Equal(fromDoc, fromUsage) {
		t.Errorf("doc.go has defaults %v, the command has %v", fromDoc, fromUsage)
	}
}

// flagNames returns the sorted first groups of the matches of pattern.
func flagNames(pattern string, text []byte) []string {
	var names []string
	for _, m := range regexp.MustCompile(pattern).FindAllSubmatch(text, -1) {
		names = append(names, string(m[1]))
	}
	slices.Sort(names)
	return names
}
