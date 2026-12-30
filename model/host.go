package model

import (
	"fmt"
	"strings"
)

// CheckHost refuses a switch's host that contains an "@". What precedes it is a
// user name or password, which must not reach an error, a prompt or a name
// server. Everything that takes a host calls this before using it.
func CheckHost(host string) error {
	if !strings.Contains(host, "@") {
		return nil
	}
	return fmt.Errorf("host ...@%s: a host cannot have a user name or password in it; give those separately: %w", HostForDisplay(host), ErrConfig)
}

// HostForDisplay is host as an error may show it: without anything before the
// last "@".
func HostForDisplay(host string) string {
	return host[strings.LastIndex(host, "@")+1:]
}
