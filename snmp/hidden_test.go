package snmp

import (
	"fmt"
	"strings"
	"testing"
)

func TestSecretsAreNotPrinted(t *testing.T) {
	const secret = "do-not-show"
	value := NewGoSNMPClient("192.0.2.1", secret)
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(format, value); strings.Contains(got, secret) || got == "" {
			t.Errorf("%s: %s", format, got)
		}
	}
}
