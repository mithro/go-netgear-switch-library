package netgearswitch

import (
	"errors"
	"io/fs"
	"testing"
)

// Windows gives every file one of two modes, whoever may read it.
func TestSecretModeIsCheckedWhereItMeansSomething(t *testing.T) {
	for _, tt := range []struct {
		goos string
		mode fs.FileMode
		ok   bool
	}{
		{"windows", 0o666, true}, {"windows", 0o444, true},
		{"linux", 0o600, true}, {"linux", 0o400, true}, {"linux", 0o666, false}, {"linux", 0o640, false}, {"linux", 0o601, false},
		{"darwin", 0o644, false}, {"freebsd", 0o644, false},
	} {
		if err := checkSecretMode(tt.goos, "x.toml", tt.mode); (err == nil) != tt.ok || err != nil && !errors.Is(err, ErrConfig) {
			t.Errorf("%s %#o: %v", tt.goos, tt.mode, err)
		}
	}
}
