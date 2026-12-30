//go:build crosslang

package crosslang

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
)

// eachModelBackend covers every backend of every model. No model lists the
// serial console, so the fakes can serve them all.
func eachModelBackend(t *testing.T, fn func(t *testing.T, m *model.SwitchModel, b model.Backend)) {
	t.Helper()
	for _, m := range model.Models() {
		for _, b := range capabilities.BackendsFor(m) {
			t.Run(m.Key+"/"+string(b), func(t *testing.T) { fn(t, m, b) })
		}
	}
}

// wholeRun reports whether a test that runs at all runs all its cases, so that
// checks on the set of them mean something: neither -run nor -skip has a pattern
// for subtests.
func wholeRun() bool {
	return !strings.Contains(flag.Lookup("test.run").Value.String()+flag.Lookup("test.skip").Value.String(), "/")
}

// facadeChoosesTransport are the operations that take no backend: with both SSH
// and telnet on offer, both libraries use SSH.
var facadeChoosesTransport = map[string]bool{"upload_certificate_scp": true}

// TestWrites runs every case of every write operation on every model and
// backend, supported or not, with each library against each library's fake. The
// four outcomes must agree; so must what is left in a fake whichever library
// wrote to it; and after a success so must what both libraries read back.
//
// Cases marked detail run on the first model of each class for a backend, or on
// all of them with $NGSW_CROSSLANG_ALL set, which takes several times as long.
func TestWrites(t *testing.T) {
	all := os.Getenv("NGSW_CROSSLANG_ALL") != ""
	detailed := map[string]bool{}
	eachModelBackend(t, func(t *testing.T, m *model.SwitchModel, b model.Backend) {
		f := factsFor(m)
		for _, op := range sharedWrites() {
			spec, ok := writeOps[op.Name]
			if !ok {
				t.Errorf("writeOps has no cases for %s", op.Name)
				continue
			}
			support := capabilities.For(m, b, op).Support
			if facadeChoosesTransport[op.Name] && b == model.BackendTelnet && m.HasBackend(model.BackendSSH) {
				continue // the same call as over SSH
			}
			cases := spec.cases(f)
			if support != capabilities.SupportSupported {
				cases = cases[:1] // refused before the arguments are looked at
			}
			kind := strings.Join([]string{string(m.Class), string(b), op.Name}, "/")
			details := all || !detailed[kind]
			if support == capabilities.SupportSupported {
				detailed[kind] = true
			}
			if !details {
				cases = slices.DeleteFunc(cases, func(c writeCase) bool {
					if c.detail {
						writeDifferences.leaveOut(strings.Join([]string{m.Key, string(b), op.Name, c.name}, "/"))
					}
					return c.detail
				})
			}
			// Agreeing that nothing works would prove little.
			var ran, worked atomic.Int64
			if support == capabilities.SupportSupported {
				t.Cleanup(func() {
					if int(ran.Load()) < len(cases) {
						return // narrowed by -run
					}
					found := map[string]string{}
					if worked.Load() == 0 {
						found["success"] = "  every case was refused or failed, though the operation is supported"
					}
					writeDifferences.check(t, strings.Join([]string{m.Key, string(b), op.Name}, "/"), found)
				})
			}
			for _, c := range cases {
				t.Run(op.Name+"/"+c.name, func(t *testing.T) {
					t.Parallel()
					w := workers.borrow(t)
					name := strings.Join([]string{m.Key, string(b), op.Name, c.name}, "/")
					found, class := compareWrite(t, w, m, b, op.Name, spec, c)
					if support != capabilities.SupportSupported && class == "" {
						t.Errorf("%s succeeded, but the capability table says %s", name, support)
					}
					ran.Add(1)
					if class == "" {
						worked.Add(1)
					}
					writeDifferences.check(t, name, found)
				})
			}
		}
	})
	t.Cleanup(func() {
		if wholeRun() {
			writeDifferences.checkAllUsed(t)
		}
	})
}

// compareWrite returns what differed, by name, and the first outcome's class.
func compareWrite(t *testing.T, w *worker, m *model.SwitchModel, b model.Backend, op string, spec writeOp, c writeCase) (map[string]string, string) {
	t.Helper()
	found := map[string]string{}
	var outcomes agreement
	readings := map[string]*agreement{}
	for _, lang := range []string{"Go", "Python"} {
		var states agreement
		for _, lib := range libraries {
			f := w.useFake(t, lang, m, b)
			who := fmt.Sprintf("%s library, %s fake", lib.name, lang)
			got := lib.run(t, w, f, op, c.args, c.protected)
			outcomes.add(got.class, who+": "+got.String())
			state := f.state(t)
			states.add(state, who)
			if got.class != "" {
				continue
			}
			for _, read := range spec.observe {
				if !supports(m, b, read) {
					continue
				}
				if readings[read] == nil {
					readings[read] = &agreement{}
				}
				for _, reader := range libraries {
					readings[read].add(readOnce(t, w, reader, f, read, state), fmt.Sprintf("%s, read by %s", who, reader.name))
				}
			}
		}
		states.report(found, "state of the "+lang+" fake", true)
	}
	outcomes.report(found, "outcome", false)
	for read, a := range readings {
		a.report(found, read, true)
	}
	return found, outcomes.values[0]
}

// readOnce reads each state of a fake once with each library: many cases leave
// a fake in the same state, and it then answers alike.
func readOnce(t *testing.T, w *worker, reader library, f *fake, op, state string) string {
	t.Helper()
	key := fmt.Sprint(reader.name, f.lang, f.model.Key, f.backend, op, sha256.Sum256([]byte(state)))
	if value, ok := readCache.Load(key); ok {
		return value.(string)
	}
	r := reader.run(t, w, f, op, nil, nil)
	value := r.class + f.anonymous(r.value)
	readCache.Store(key, value)
	return value
}

var readCache sync.Map

// agreement collects what should all be the same value, and who said it.
type agreement struct{ values, who []string }

func (a *agreement) add(value, who string) {
	a.values = append(a.values, value)
	a.who = append(a.who, who)
}

// report records in found, under name, each value that is not like the first.
func (a *agreement) report(found map[string]string, name string, long bool) {
	var lines []string
	for i, v := range a.values {
		if v != a.values[0] {
			if long {
				lines = append(lines, fmt.Sprintf("  %s | %s, %s", a.who[0], a.who[i], firstDifference(a.values[0], v)))
				continue
			}
			lines = append(a.who[:len(a.who):len(a.who)], "")
			break
		}
	}
	if lines != nil {
		found[name] = strings.TrimSpace(strings.Join(lines, "\n  "))
	}
}

func supports(m *model.SwitchModel, b model.Backend, op string) bool {
	o, err := capabilities.OperationByName(op)
	return err == nil && capabilities.For(m, b, o).Support == capabilities.SupportSupported
}
