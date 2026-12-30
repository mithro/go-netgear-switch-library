package model

import "testing"

func TestHostForDisplay(t *testing.T) {
	for host, want := range map[string]string{
		"":                       "",
		"192.0.2.7":              "192.0.2.7",
		"switch.example:8080":    "switch.example:8080",
		"admin:pw@192.0.2.7":     "192.0.2.7",
		"admin:p@w@192.0.2.7:81": "192.0.2.7:81",
	} {
		if got := HostForDisplay(host); got != want {
			t.Errorf("HostForDisplay(%q) = %q, want %q", host, got, want)
		}
	}
}
