package fmtx

import (
	"fmt"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// HostKeyStatusText returns s as text for people.
func HostKeyStatusText(s model.SSHHostKeyStatus) string {
	ssh, generating := "off", "the switch does not say"
	if s.SSHEnabled {
		ssh = "on"
	}
	if s.Generating != nil {
		generating = keyTypes(s.Generating)
	}
	present := keyTypes(s.Present)
	if s.Present == nil {
		present = "not known: the switch shows an empty line, which may mean none"
	}
	return fmt.Sprintf("SSH: %s\nhost keys: %s\nbeing generated: %s", ssh, present, generating)
}

// HostKeyResultText returns r as text for people: the state, then the warnings.
func HostKeyResultText(r model.SSHHostKeyResult) string {
	lines := []string{"ok: the switch now has these host keys: " + keyTypes(r.After.Present)}
	if !r.Changed {
		lines[0] = "ok: there was no such host key; nothing was sent. The switch has these: " + keyTypes(r.After.Present)
	}
	if r.SHA256 != "" {
		lines = append(lines, "the RSA key that was copied: "+r.SHA256)
	}
	for _, w := range r.Warnings {
		lines = append(lines, "warning: "+w)
	}
	return strings.Join(lines, "\n")
}

func keyTypes(types []model.SSHKeyType) string {
	if len(types) == 0 {
		return "none"
	}
	names := make([]string, len(types))
	for i, t := range types {
		names[i] = string(t)
	}
	return strings.Join(names, ", ")
}
