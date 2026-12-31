package webui

// writer_internal_test.go: white-box coverage for writer.go's unexported
// defaultGoAheadSleep and goaheadPoECycleComplete helpers -- neither is
// reachable from package webui_test's black-box tests (defaultGoAheadSleep
// is only ever exercised through WithClock-injected fakes there, since a
// real 60s PoE-cycle deadline is too slow for a unit test; the "port
// absent from the parsed rows" case goaheadPoECycleComplete's `now == nil`
// guard exists for has no black-box fake session that produces it without
// also breaking the write's own admin-state verify first). Mirrors
// snmp/writer_cycle_test.go's package-internal defaultSleep coverage
// (TestDefaultSleep*) exactly.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultGoAheadSleepReturnsCtxErrOnCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := defaultGoAheadSleep(ctx, 10*time.Millisecond); !errors.Is(err, context.Canceled) {
		t.Fatalf("defaultGoAheadSleep(cancelled, 10ms) = %v, want context.Canceled", err)
	}
}

func TestDefaultGoAheadSleepZeroDurationCancelledContextReturnsCtxErr(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := defaultGoAheadSleep(ctx, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("defaultGoAheadSleep(cancelled, 0) = %v, want context.Canceled", err)
	}
}

func TestDefaultGoAheadSleepZeroDurationIsNoOpWhenNotCancelled(t *testing.T) {
	if err := defaultGoAheadSleep(context.Background(), 0); err != nil {
		t.Fatalf("defaultGoAheadSleep(0): %v", err)
	}
}

func TestDefaultGoAheadSleepWaitsForDurationWhenNotCancelled(t *testing.T) {
	start := time.Now()
	if err := defaultGoAheadSleep(context.Background(), 10*time.Millisecond); err != nil {
		t.Fatalf("defaultGoAheadSleep(10ms): %v", err)
	}
	if elapsed := time.Since(start); elapsed < 10*time.Millisecond {
		t.Errorf("defaultGoAheadSleep(10ms) returned after %v, want >= 10ms", elapsed)
	}
}

// TestGoaheadPoECycleCompleteNilStatus exercises the `now == nil` guard: a
// port with no status (poeStatus returns an error instead) can never be
// considered "back", whatever it was doing before.
func TestGoaheadPoECycleCompleteNilStatus(t *testing.T) {
	if goaheadPoECycleComplete(nil, nil) {
		t.Error("goaheadPoECycleComplete(nil, nil) = true, want false")
	}
}

// A page that opens the login page counts as one only if it does nothing else, and
// only for a model that logs in there.
func TestIsLoginPageOnARedirect(t *testing.T) {
	raw, err := os.ReadFile("testdata/http/py-netgear-plus/gs308ep_unauthenticated.html")
	if err != nil {
		t.Fatal(err)
	}
	page := string(raw)
	for key, spec := range HTTPSpecs {
		if got, want := isLoginPage(spec, page), key == "gs305ep" || key == "gs105pe"; got != want {
			t.Errorf("%s: isLoginPage = %v, want %v", key, got, want)
		}
	}
	for name, changed := range map[string]string{
		"has a body":        strings.Replace(page, "<body>", "<body>port 1", 1),
		"opens another one": strings.Replace(page, "/login.cgi", "/dashboard.cgi", 1),
		"goes on":           page + "<p>port 1</p>",
	} {
		if changed == page || isLoginPage(HTTPSpecs["gs305ep"], changed) {
			t.Errorf("a page that %s is taken for the login page, or was not changed", name)
		}
	}
}

// Of all the captures, only the login pages may be taken for one, and every
// FASTPATH page carries the err_flag that apply requires of a reply.
func TestIsLoginPageOnTheCaptures(t *testing.T) {
	t.Parallel()
	login := map[string]string{ // file: the model it is for
		"ntgrrc/gs305ep_login.html": "gs305ep", "py-netgear-plus/gs308ep_unauthenticated.html": "gs305ep", "gsm7252ps_login.html": "gsm7252ps", "gs110emx_login.html": "gs110emx",
		"gs110emx_fw1028_login_sessions_full.html": "gs110emx",
	}
	var files []string
	for _, dir := range []string{"", "ntgrrc/", "py-netgear-plus/"} {
		found, err := filepath.Glob("testdata/http/" + dir + "*.html")
		if err != nil || len(found) == 0 {
			t.Fatalf("no captures in %q: %v", dir, err)
		}
		files = append(files, found...)
	}
	for _, file := range files {
		name := strings.TrimPrefix(filepath.ToSlash(file), "testdata/http/")
		page, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if key, ok := login[name]; ok {
			delete(login, name)
			if !isLoginPage(HTTPSpecs[key], string(page)) {
				t.Errorf("%s is not recognised as the login page", name)
			}
			continue
		}
		for key, spec := range HTTPSpecs {
			if isLoginPage(spec, string(page)) {
				t.Errorf("%s: %s is taken for the login page", key, name)
			}
		}
		if (strings.HasPrefix(name, "gsm") || strings.HasPrefix(name, "m4300")) && !fastpathErrFlagRE.Match(page) {
			t.Errorf("%s has no err_flag", name)
		}
	}
	for name := range login {
		t.Errorf("%s is missing", name)
	}
}
