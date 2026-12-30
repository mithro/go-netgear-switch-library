package model

import (
	"errors"
	"strings"
	"testing"
)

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

func TestCheckHostRefusesUserInfo(t *testing.T) {
	for _, host := range []string{"", "192.0.2.7", "switch.example:8080", "[fe80::1%eth0]:80"} {
		if err := CheckHost(host); err != nil {
			t.Errorf("CheckHost(%q) = %v", host, err)
		}
	}
	for _, host := range []string{"admin:hunter2@192.0.2.7", "hunter2@192.0.2.7:80", "a@hunter2@192.0.2.7", "hunter2@"} {
		if err := CheckHost(host); !errors.Is(err, ErrConfig) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("CheckHost(%q) = %v", host, err)
		}
	}
}
