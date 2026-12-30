package fastpath

import (
	"strings"
	"testing"
)

// A word the library does not know must reach the user, however long the answer.
func TestUnknownServiceStateIsQuoted(t *testing.T) {
	text := strings.Repeat("Some Other Setting............................. 5\n", 10) +
		"HTTP Mode (Secure)............................. Starting\n"
	_, _, err := serviceState(text, "HTTP Mode (Secure)")
	if err == nil || !strings.Contains(err.Error(), `says "Starting" for "HTTP Mode (Secure)"`) {
		t.Errorf("serviceState = %v, want the switch's word", err)
	}
	if _, _, err := serviceState(text, "HTTP Mode (Unsecure)"); err == nil || !strings.Contains(err.Error(), "Some Other Setting") {
		t.Errorf("serviceState without the line = %v, want the start of the answer", err)
	}
}
