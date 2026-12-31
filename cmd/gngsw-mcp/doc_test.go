package main

import (
	"bytes"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestDocMatchesServer fails when the flags or tools in doc.go differ from what
// the server has.
func TestDocMatchesServer(t *testing.T) {
	doc, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatal(err)
	}
	noEnv := func(string) (string, bool) { return "", false }
	var usage bytes.Buffer
	if _, err := parseOptions([]string{"-h"}, noEnv, &usage); err == nil {
		t.Fatal("parseOptions(-h) returned no error")
	}
	documented := matches(`(?m)^//\t(-[a-z-]+) `, doc)
	actual := matches(`(?m)^  (-[a-z-]+)`, usage.Bytes())
	if len(actual) == 0 || !slices.Equal(documented, actual) {
		t.Errorf("doc.go has flags %v, the command has %v", documented, actual)
	}

	opts, err := parseOptions(nil, noEnv, &usage)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"host": opts.host, "port": strconv.Itoa(opts.port), "transport": opts.transport,
	} {
		line := regexp.MustCompile(`(?m)^//\t-` + name + ` .*$`).FindString(string(doc))
		if !strings.Contains(line, "(default "+value+")") {
			t.Errorf("doc.go does not give the default %q of -%s: %q", value, name, line)
		}
	}

	reads, writes, ok := bytes.Cut(doc, []byte("Available only if"))
	if !ok {
		t.Fatal(`doc.go has no "Available only if"`)
	}
	sortedTools := func(env EnvFunc) []string {
		names := toolNames(t, BuildServer(env))
		slices.Sort(names)
		return names
	}
	const tool = `\b([a-z]+(?:_[a-z][a-z0-9]*)+|identify|snapshot)[,\n]`
	_, reads, _ = bytes.Cut(reads, []byte("Always available:"))
	writes, _, _ = bytes.Cut(writes, []byte("Writes follow"))
	if got, want := matches(tool, reads), sortedTools(noEnv); !slices.Equal(got, want) {
		t.Errorf("doc.go has tools %v, the server has %v", got, want)
	}
	allow := func(name string) (string, bool) { return "1", name == writeEnvVar }
	all := append(matches(tool, reads), matches(tool, writes)...)
	slices.Sort(all)
	if want := sortedTools(allow); !slices.Equal(all, want) {
		t.Errorf("with writes, doc.go has tools %v, the server has %v", all, want)
	}
}

// matches returns the sorted first groups of the matches of pattern.
func matches(pattern string, text []byte) []string {
	var names []string
	for _, m := range regexp.MustCompile(pattern).FindAllSubmatch(text, -1) {
		names = append(names, string(m[1]))
	}
	slices.Sort(names)
	return names
}
