package model

import "strings"

// HostForDisplay is host as an error may show it: without anything before the
// last "@", which may be a password somebody put in the host.
func HostForDisplay(host string) string {
	return host[strings.LastIndex(host, "@")+1:]
}
