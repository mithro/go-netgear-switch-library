package netgearswitch

import (
	"os"
	"testing"
	"time"
)

// TestMain shortens the wait after each prompt of a recording: the fakes answer at once,
// and with half a second each, the recordings took longer than all other tests.
func TestMain(m *testing.M) {
	recordQuiet = 100 * time.Millisecond
	os.Exit(m.Run())
}
