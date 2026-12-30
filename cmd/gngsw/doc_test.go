package main

import (
	"maps"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// TestDocMatchesCommands fails when the commands, their arguments, their flags or
// the defaults of the flags in doc.go differ from what the program has.
func TestDocMatchesCommands(t *testing.T) {
	text, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(text)
	root := newRootCmd(&cmdContext{app: &App{}, flags: &globalFlags{}})

	// The flags of the root and of every write are listed once.
	global := docFlags(docSection(t, doc, "Flags for every command"))
	if want := commandFlags(root.PersistentFlags(), nil); !maps.Equal(global, want) {
		t.Errorf("doc.go has global flags %v, the command has %v", global, want)
	}
	reads, writes := docSection(t, doc, "Commands that read"), docSection(t, doc, "Commands that write")
	writes, common, ok := strings.Cut(writes, "Each of them asks")
	if !ok {
		t.Fatal(`doc.go has no "Each of them asks"`)
	}
	shared := docFlags(strings.Join(regexp.MustCompile(`(?m)^\t.*$`).FindAllString(common, -1), "\n"))
	known := maps.Clone(global)
	maps.Copy(known, shared)

	readDocs, writeDocs := docCommands(t, reads), docCommands(t, writes)
	wantReads, wantWrites := map[string]bool{}, map[string]bool{}
	var visit func(cmd *cobra.Command)
	visit = func(cmd *cobra.Command) {
		for _, sub := range cmd.Commands() {
			visit(sub)
		}
		if cmd == root || cmd.CommandPath() == "gngsw vlan" || cmd.CommandPath() == "gngsw snmp-community" {
			return // these only print their usage
		}
		// A command has --force exactly when it writes. One whose arguments are
		// optional, as "poe [port] [on|off]", also reads without them.
		name := strings.TrimPrefix(cmd.CommandPath(), "gngsw ")
		_, args, _ := strings.Cut(cmd.Use, " ")
		optional := strings.HasPrefix(args, "[")
		if optional {
			args = strings.NewReplacer("[port]", "PORT", "[", "", "]", "").Replace(args)
		}
		usage := strings.TrimSpace(name + " " + args)
		entry := readDocs[usage]
		var skip map[string]string
		if cmd.Flags().Lookup("force") == nil {
			wantReads[usage] = true
		} else {
			wantWrites[usage] = true
			entry = writeDocs[usage]
			if optional {
				wantReads[name] = true
			}
			skip = shared
			for flag := range shared {
				if cmd.Flags().Lookup(flag) == nil {
					t.Errorf("command %q has no --%s", name, flag)
				}
			}
		}
		want := commandFlags(cmd.LocalNonPersistentFlags(), skip)
		maps.Copy(known, want)
		got := docFlags(entry)
		maps.DeleteFunc(got, func(flag, _ string) bool { _, ok := skip[flag]; return ok })
		if entry != "" && !maps.Equal(got, want) {
			t.Errorf("for %q, doc.go has flags %v, the command has %v", name, got, want)
		}
	}
	visit(root)

	for _, list := range []struct {
		kind string
		got  map[string]string
		want map[string]bool
	}{{"read", readDocs, wantReads}, {"write", writeDocs, wantWrites}} {
		for usage := range list.want {
			if _, ok := list.got[usage]; !ok {
				t.Errorf("doc.go does not list %q as a command that %ss", usage, list.kind)
			}
		}
		for usage := range list.got {
			if !list.want[usage] {
				t.Errorf("doc.go lists %q, which is not a command that %ss", usage, list.kind)
			}
		}
	}
	for flag := range docFlags(strings.ReplaceAll(doc, `"`, " ")) {
		if _, ok := known[flag]; !ok {
			t.Errorf("doc.go names --%s, which does not exist", flag)
		}
	}
}

// docSection returns the text under a heading of doc, without comment markers.
func docSection(t *testing.T, doc, heading string) string {
	t.Helper()
	_, section, ok := strings.Cut(doc, "// # "+heading+"\n")
	if !ok {
		t.Fatalf("doc.go has no section %q", heading)
	}
	section, _, _ = strings.Cut(section, "\n// # ")
	return regexp.MustCompile(`(?m)^// ?`).ReplaceAllString(section, "")
}

// docCommands maps each command in a list, with its arguments, to its entry. An
// entry goes on over the lines that are indented further.
func docCommands(t *testing.T, section string) map[string]string {
	t.Helper()
	entries := map[string]string{}
	usage := ""
	for line := range strings.Lines(section) {
		line, listed := strings.CutPrefix(line, "\t")
		switch {
		case !listed:
			usage = ""
		case !strings.HasPrefix(line, " "):
			usage, _, _ = strings.Cut(line, "  ")
			if _, ok := entries[usage]; ok {
				t.Errorf("doc.go lists %q twice", usage)
			}
			entries[usage] = line
		case usage != "":
			entries[usage] += line
		}
	}
	return entries
}

// docFlags maps the flags named in text to their defaults, "" if none is given.
func docFlags(text string) map[string]string {
	flags := map[string]string{}
	for i, part := range regexp.MustCompile(`(^|\s)--`).Split(text, -1) {
		if i == 0 {
			continue
		}
		name := regexp.MustCompile(`^[a-z0-9-]+`).FindString(part)
		flags[name] = ""
		if m := regexp.MustCompile(`\(default\s+([^)]+)\)`).FindStringSubmatch(part); m != nil {
			flags[name] = m[1]
		}
	}
	return flags
}

// commandFlags maps the flags of a command to their defaults, "" for a zero
// one. It leaves out help and the flags in skip.
func commandFlags(set *pflag.FlagSet, skip map[string]string) map[string]string {
	flags := map[string]string{}
	set.VisitAll(func(f *pflag.Flag) {
		if _, ok := skip[f.Name]; ok || f.Name == "help" {
			return
		}
		flags[f.Name] = f.DefValue
		if f.DefValue == "false" || f.DefValue == "0" || f.DefValue == "[]" {
			flags[f.Name] = ""
		}
	})
	return flags
}
