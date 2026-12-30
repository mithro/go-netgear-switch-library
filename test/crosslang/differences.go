//go:build crosslang

package crosslang

import (
	"path"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// difference is a known disagreement between the libraries. It is not a
// skip: every case it names must still run and disagree in exactly the ways
// listed, so it fails as soon as either library changes.
type difference struct {
	// cases is a path.Match pattern, "model/backend/operation/case".
	cases string
	// parts are the comparisons that differ.
	parts []string
	why   string
}

// knownDifferences is a list of differences which one test checks.
type knownDifferences struct {
	list []difference
	mu   sync.Mutex
	hits map[int]int
	// left are the cases left out of this run (see writeCase.detail).
	left []string
}

// transportOnly replaces what follows from Python failing to connect over SSH
// to a fake that has only telnet.
func transportOnly(found map[string]string, b model.Backend, pythonError string) map[string]string {
	if b == model.BackendTelnet && strings.Contains(pythonError, "SSH connect/auth failed") {
		return map[string]string{"transport": "  Python tried SSH: " + tail(pythonError)}
	}
	return found
}

func known(list ...difference) *knownDifferences {
	return &knownDifferences{list: list, hits: map[int]int{}}
}

// check compares what differed in one case with what is known to differ.
func (k *knownDifferences) check(t *testing.T, name string, found map[string]string) {
	t.Helper()
	var want []string
	var why []string
	for i, d := range k.list {
		if ok, err := path.Match(d.cases, name); err != nil {
			t.Fatalf("pattern %q: %v", d.cases, err)
		} else if ok {
			k.mu.Lock()
			k.hits[i]++
			k.mu.Unlock()
			want = append(want, d.parts...)
			why = append(why, d.why)
		}
	}
	for part, detail := range found {
		if !slices.Contains(want, part) {
			t.Errorf("%s: %s differs:\n%s", name, part, detail)
		}
	}
	for _, part := range want {
		if _, differs := found[part]; !differs {
			t.Errorf("%s: %s now agrees; remove it from the known differences (%s)", name, part, strings.Join(why, "; "))
		}
	}
}

// leaveOut notes a case that this run does not have.
func (k *knownDifferences) leaveOut(name string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.left = append(k.left, name)
}

// checkAllUsed fails for an entry that no longer names any case, not even one
// that was left out. Call it when every case has run.
func (k *knownDifferences) checkAllUsed(t *testing.T) {
	t.Helper()
	for i, d := range k.list {
		leftOut := slices.ContainsFunc(k.left, func(name string) bool {
			ok, _ := path.Match(d.cases, name) // check has tried the pattern
			return ok
		})
		if k.hits[i] == 0 && !leftOut {
			t.Errorf("known difference %q matches no case (%s)", d.cases, d.why)
		}
	}
}
