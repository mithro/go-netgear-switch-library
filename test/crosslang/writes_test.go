//go:build crosslang

package crosslang

import (
	"cmp"
	"crypto/sha256"
	"flag"
	"fmt"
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
func TestWrites(t *testing.T) {
	eachModelBackend(t, func(t *testing.T, m *model.SwitchModel, b model.Backend) {
		f := factsFor(m)
		onlyGo := func(op string, args arguments) {
			t.Run(op+"/only-go", func(t *testing.T) {
				t.Parallel()
				w := workers.borrow(t)
				if got := runPython(t, w, w.useFake(t, "Go", m, b), op, args, nil); got.class != unsupported {
					t.Errorf("Python says %s, not that it has none; if it has this now, change onlyGoHas", got)
				}
			})
		}
		for _, op := range sharedReads() {
			if onlyGoHas(m, b, op.Name) {
				onlyGo(op.Name, nil)
			}
		}
		for _, op := range sharedWrites() {
			spec, ok := writeOps[op.Name]
			if !ok {
				t.Errorf("writeOps has no cases for %s", op.Name)
				continue
			}
			if onlyGoHas(m, b, op.Name) {
				onlyGo(op.Name, spec.usual(f).args)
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
			// Agreeing that nothing works would prove little.
			var ran, worked atomic.Int64
			goOutcomes := make([]outcome, len(cases)) // each written by its own case
			if support == capabilities.SupportSupported {
				t.Cleanup(func() {
					if int(ran.Load()) < len(cases) {
						return // narrowed by -run
					}
					found := findings{}
					if worked.Load() == 0 {
						found[success] = finding{goOutcomes[0].String(), "  every case was refused or failed, though the operation is supported"}
					}
					writeDifferences.check(t, strings.Join([]string{m.Key, string(b), op.Name}, "/"), found, nil)
				})
			}
			for i, c := range cases {
				t.Run(op.Name+"/"+c.name, func(t *testing.T) {
					t.Parallel()
					w := workers.borrow(t)
					name := strings.Join([]string{m.Key, string(b), op.Name, c.name}, "/")
					found, got := compareWrite(t, w, m, b, op.Name, spec, c)
					if support != capabilities.SupportSupported && got.class == "" {
						t.Errorf("%s succeeded, but the capability table says %s", name, support)
					}
					goOutcomes[i] = got
					if got.class == "" {
						worked.Add(1)
					}
					ran.Add(1)
					writeDifferences.check(t, name, found, nil)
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

// compareWrite returns what differed, and what Go made of Go's fake.
func compareWrite(t *testing.T, w *worker, m *model.SwitchModel, b model.Backend, op string, spec writeOp, c writeCase) (findings, outcome) {
	t.Helper()
	found := findings{}
	var outcomes agreement
	var first *outcome
	readings := map[string]*agreement{}
	for _, lang := range []string{"Go", "Python"} {
		var states agreement
		before := ""
		for _, lib := range libraries {
			f := w.useFake(t, lang, m, b)
			who := fmt.Sprintf("%s library, %s fake", lib.name, lang)
			before = f.pristine
			got := lib.run(t, w, f, op, c.args, c.protected)
			if first == nil {
				first = &got
			}
			outcomes.add(cmp.Or(got.class, "ok"), who+": "+got.String())
			state := f.state(t)
			states.add(state, who)
			if got.class != "" {
				continue
			}
			for _, read := range spec.observe {
				if !supports(m, b, read) || onlyGoHas(m, b, read) {
					continue
				}
				if readings[read] == nil {
					readings[read] = &agreement{}
				}
				for _, reader := range libraries {
					value := readOnce(t, w, reader, f, read, state)
					if mw := powerInUse[m.Key+"/"+string(b)][lang]; read == "get_poe_budget" && mw != 0 {
						value = strings.Replace(value, fmt.Sprintf("consumed_mw: %d,", mw), "consumed_mw: as captured,", 1)
					}
					readings[read].add(value, fmt.Sprintf("%s, read by %s", who, reader.name))
				}
			}
		}
		if s := states.values; s[0] != s[1] {
			found["state of the "+lang+" fake"] = finding{changedBy(before, s[0], s[1]), states.detail(true)}
		}
	}
	if outcomes.differ() {
		found["outcome"] = finding{strings.Join(outcomes.values, " | "), outcomes.detail(false)}
	}
	for read, a := range readings {
		if a.differ() {
			found[read] = finding{a.pattern(), a.detail(true)}
		}
	}
	return found, *first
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

func (a *agreement) differ() bool {
	return slices.ContainsFunc(a.values, func(v string) bool { return v != a.values[0] })
}

// pattern gives equal values the same letter: "aabb" for two, then two others.
func (a *agreement) pattern() string {
	var seen []string
	out := make([]byte, len(a.values))
	for i, v := range a.values {
		n := slices.Index(seen, v)
		if n < 0 {
			n, seen = len(seen), append(seen, v)
		}
		out[i] = byte('a' + n) //nolint:gosec // at most eight values
	}
	return string(out)
}

// detail is who said what, or, for long values, where each that is not like the
// first parts from it.
func (a *agreement) detail(long bool) string {
	if !long {
		return "  " + strings.Join(a.who, "\n  ")
	}
	var lines []string
	for i, v := range a.values {
		if v != a.values[0] {
			lines = append(lines, fmt.Sprintf("  %s | %s, %s", a.who[0], a.who[i], firstDifference(a.values[0], v)))
		}
	}
	return strings.Join(lines, "\n")
}

func supports(m *model.SwitchModel, b model.Backend, op string) bool {
	o, err := capabilities.OperationByName(op)
	return err == nil && capabilities.For(m, b, o).Support == capabilities.SupportSupported
}
