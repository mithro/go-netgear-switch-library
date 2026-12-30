//go:build crosslang

package crosslang

import (
	"fmt"
	"maps"
	"path"
	"strings"
	"sync"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// finding is one part of a case in which the libraries differ. how says in what
// way, in few enough words to be written down in known.go; detail is for the
// person who reads the failure.
type finding struct{ how, detail string }

// findings are what differed in one case, by part.
type findings map[string]finding

// parts are the findings that are expected: what differs, and how.
type parts map[string]string

// difference is a known disagreement between the libraries. It is not a skip:
// every case it names must still run and disagree in exactly the parts listed
// and in exactly that way, so it fails as soon as either library changes.
type difference struct {
	// cases is a path.Match pattern, "model/backend/operation/case".
	cases string
	parts parts
	why   string
}

// knownDifferences is a list of differences which one test checks.
type knownDifferences struct {
	list []difference
	mu   sync.Mutex
	hits map[int]int
}

func known(list ...difference) *knownDifferences {
	return &knownDifferences{list: list, hits: map[int]int{}}
}

// success is the part that says a supported operation failed with Go. Its how
// is some of the error's text; every other part's is exact.
const success = "success"

func describes(name, how string, f finding) bool {
	if name == success {
		return how != "" && strings.Contains(f.how, how)
	}
	return f.how == how
}

// expected gathers what the list says of one case, and why. It calls hit with
// each entry it uses.
func (k *knownDifferences) expected(name string, hit func(i int)) (parts, []string, error) {
	want := parts{}
	var why []string
	for i, d := range k.list {
		if ok, err := path.Match(d.cases, name); err != nil {
			return nil, nil, fmt.Errorf("pattern %q: %w", d.cases, err)
		} else if ok {
			hit(i)
			for part, how := range d.parts {
				if first, twice := want[part]; twice && first != how {
					return nil, nil, fmt.Errorf("%s: two known differences say how %s differs", name, part)
				}
				want[part] = how
			}
			why = append(why, d.why)
		}
	}
	return want, why, nil
}

// check compares what differed in one case with what is known to differ: by the
// list, and by inherited, which may be nil (see asLibraries).
func (k *knownDifferences) check(t *testing.T, name string, found findings, inherited parts) {
	t.Helper()
	want, why, err := k.expected(name, func(i int) {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.hits[i]++
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(inherited) > 0 {
		maps.Copy(want, inherited)
		why = append(why, "as the libraries do, see writeDifferences")
	}
	for name2, f := range found {
		how, expected := want[name2]
		switch {
		case !expected:
			t.Errorf("%s: %s differs: %q\n%s", name, name2, f.how, f.detail)
		case !describes(name2, how, f):
			t.Errorf("%s: %s differs, but not as known: %q, want %q (%s)\n%s",
				name, name2, f.how, how, strings.Join(why, "; "), f.detail)
		}
	}
	for name2 := range want {
		if _, differs := found[name2]; !differs {
			t.Errorf("%s: %s now agrees; remove it from the known differences (%s)", name, name2, strings.Join(why, "; "))
		}
	}
}

// checkAllUsed fails for an entry that no longer names any case. Call it when
// every case has run.
func (k *knownDifferences) checkAllUsed(t *testing.T) {
	t.Helper()
	for i, d := range k.list {
		if k.hits[i] == 0 {
			t.Errorf("known difference %q matches no case (%s)", d.cases, d.why)
		}
	}
}

// changedBy names those who changed a fake's state from what it was before.
func changedBy(before, goState, pythonState string) string {
	switch {
	case goState != before && pythonState != before:
		return "both"
	case goState != before:
		return "Go"
	case pythonState != before:
		return "Python"
	}
	return "neither"
}

// contender is one of the two programs that a CLI or MCP case compares.
type contender[R any] struct {
	name string
	fake *fake
	run  func() R
}

// runBoth runs both programs, each against its fake as good as new, and reports
// a difference in the state they leave it in. The fakes are of one language and
// model, or are the same one.
func runBoth[R any](t *testing.T, a, b contender[R]) (resA, resB R, found findings) {
	t.Helper()
	run := func(c contender[R]) (R, string, string) {
		c.fake.refresh(t)
		before := c.fake.state(t)
		res := c.run()
		return res, before, c.fake.state(t)
	}
	resA, before, stateA := run(a)
	resB, _, stateB := run(b)
	found = findings{}
	if stateA != stateB {
		found["state"] = finding{changedBy(before, stateA, stateB),
			fmt.Sprintf("  after %s, then after %s, %s", a.name, b.name, firstDifference(stateA, stateB))}
	}
	return resA, resB, found
}

// asLibraries is how two programs must differ in a write case because the
// libraries do on Go's fake, by writeDifferences. describe says how a
// program shows one outcome beside another.
func asLibraries(t *testing.T, name string, describe func(goOutcome, pyOutcome string) parts) parts {
	t.Helper()
	lib, _, err := writeDifferences.expected(name, func(int) {})
	if err != nil {
		t.Fatal(err)
	}
	out := parts{}
	if both, differ := lib["outcome"]; differ {
		each := strings.Split(both, " | ")
		out = describe(each[0], each[1])
	}
	if who, differs := lib[goFake]; differs {
		out["state"] = who
	}
	return out
}

// pythonDialsSSH reports whether b is telnet on a model that also has SSH. The
// Python CLI and MCP server then use SSH, whichever is asked for: Python main's
// build_sync_cli_client gets no word of it. TestPythonTakesTelnetForSSH holds that, and
// the other tests compare Go over telnet with Go over SSH there, which they
// compare with Python.
func pythonDialsSSH(m *model.SwitchModel, b model.Backend) bool {
	return b == model.BackendTelnet && m.HasBackend(model.BackendSSH)
}

// firstWith reports whether m is the first model on which both support op over b, and,
// for an operation that acts on PoE, has a port that powers something.
func firstWith(m *model.SwitchModel, b model.Backend, op string) bool {
	for _, first := range model.Models() {
		if first.HasBackend(b) && supports(first, b, op) && !onlyGoWrites(first, b, op) && (!waitTools[op] || factsFor(first).powers) {
			return first.Key == m.Key
		}
	}
	return false
}
