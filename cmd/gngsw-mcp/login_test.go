package main

import (
	"strings"
	"testing"
)

// A client reads the descriptions before it calls, so what a web login does stands there:
// at the backend argument of every tool that has one to choose, and at upload_certificate.
func TestToolsTellWhatAWebLoginDoes(t *testing.T) {
	const said = "every login to the web UI (http) of a GSM7228PS (S3300), also one only to read, makes the switch save"
	session := newTestSession(t, BuildServer(mapEnv(map[string]string{writeEnvVar: "1"})))
	backends := 0
	for name, tool := range listToolDefs(t, session) {
		schema, _ := tool.InputSchema.(map[string]any)
		properties, _ := schema["properties"].(map[string]any)
		argument, _ := properties["backend"].(map[string]any)
		text, _ := argument["description"].(string)
		if want := argument != nil && name != "get_support"; strings.Contains(text, said) != want {
			t.Errorf("%s: backend is described as %q", name, text)
		} else if want {
			backends++
		}
		if strings.Contains(tool.Description, said) != (name == "upload_certificate") {
			t.Errorf("%s is described as %q", name, tool.Description)
		}
	}
	if backends < 30 {
		t.Errorf("only %d tools with a backend", backends)
	}
}
