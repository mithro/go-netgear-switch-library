package model

import (
	"fmt"
	"strings"
)

// CheckHost returns an error wrapping [ErrConfig] if a switch's host contains
// "@", which usually means that a user name or password was put in front of it.
// The error leaves that part out. Every function of this library that takes a
// host calls it.
func CheckHost(host string) error {
	if !strings.Contains(host, "@") {
		return nil
	}
	return fmt.Errorf("host ...@%s: a host cannot have a user name or password in it; give those separately: %w", HostForDisplay(host), ErrConfig)
}

// HostForDisplay returns host without anything up to its last "@", so that an
// error or a listing does not show a password put there by mistake.
func HostForDisplay(host string) string {
	return host[strings.LastIndex(host, "@")+1:]
}
