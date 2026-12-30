package virtual

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// saveTestOids are typed out in full on purpose; see snmp/saveconfig_test.go.
var saveTestOids = map[string]struct{ save, status string }{
	"gsm7252ps": {"1.3.6.1.4.1.4526.10.1.3.1.0", "1.3.6.1.4.1.4526.10.1.3.11.0"},
	"gsm7228ps": {"1.3.6.1.4.1.4526.11.1.3.1.0", "1.3.6.1.4.1.4526.11.1.3.11.0"},
}

func quickSave() snmp.SaveConfigTimeouts {
	timeouts := snmp.DefaultSaveConfigTimeouts()
	timeouts.Timeout = time.Second
	timeouts.FastInterval = 10 * time.Millisecond
	return timeouts
}

// shortSave makes the fake's save fast but still visible.
func shortSave(c *SaveConfigSim) {
	c.InProcessDelay, c.InProcess = 30*time.Millisecond, 400*time.Millisecond
}

// startSaveFake starts a fake with its save behaviour set by prepare, and
// returns it with a client and a writer talking to it.
func startSaveFake(t *testing.T, modelKey string, prepare func(*SaveConfigSim)) (*VirtualSwitch, snmp.WriteClient, *snmp.Writer) {
	t.Helper()
	vsw, err := NewVirtualSwitch(modelKey)
	if err != nil {
		t.Fatal(err)
	}
	if prepare != nil {
		prepare(&vsw.State.SaveConfig)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	client := snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "public")
	m, err := model.GetModel(modelKey)
	if err != nil {
		t.Fatal(err)
	}
	w, err := snmp.NewWriter(client, m)
	if err != nil {
		t.Fatal(err)
	}
	return vsw, client, w
}

// saveSim returns the fake's save state and whether anything is unsaved.
func saveSim(vsw *VirtualSwitch) (SaveConfigSim, bool) {
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	unsaved := vsw.State.Unsaved()
	return vsw.State.SaveConfig, unsaved
}

func TestSaveObjectsReadAsOnTheRealSwitches(t *testing.T) {
	for key, oids := range saveTestOids {
		vsw, err := NewVirtualSwitch(key)
		if err != nil {
			t.Fatal(err)
		}
		m := vsw.State.OIDMap()
		if got := m[oids.save]; got != (OIDEntry{"INTEGER", "2"}) {
			t.Errorf("%s agentSaveConfig = %v, want INTEGER 2", key, got)
		}
		if got := m[oids.status]; got != (OIDEntry{"INTEGER", "3"}) {
			t.Errorf("%s agentSaveConfigStatus = %v, want INTEGER 3", key, got)
		}
	}
	for _, key := range []string{"m4300-24x", "m4300-16x", "gs728tpp"} {
		vsw, err := NewVirtualSwitch(key)
		if err != nil {
			t.Fatal(err)
		}
		for oid := range vsw.State.OIDMap() {
			if strings.Contains(oid, ".4526.") && (strings.HasSuffix(oid, ".1.3.1.0") || strings.HasSuffix(oid, ".1.3.11.0")) {
				t.Errorf("%s projects %s, which nobody has read there", key, oid)
			}
		}
	}
}

func TestDestructiveNeighboursOfSaveAreNotWritable(t *testing.T) {
	for key, oids := range saveTestOids {
		vsw, client, _ := startSaveFake(t, key, nil)
		base := strings.TrimSuffix(oids.save, ".1.0")
		for _, n := range []int{2, 4, 5, 9, 10, 11, 12, 13, 14} {
			vb := snmp.SetVarbind{OID: fmt.Sprintf("%s.%d.0", base, n), Value: 1, TypeLetter: "i"}
			if err := client.Set(context.Background(), vb); !errors.Is(err, model.ErrSNMP) {
				t.Errorf("%s: SET %s = %v, want it rejected", key, vb.OID, err)
			}
		}
		if sim, unsaved := saveSim(vsw); sim.Requests != 0 || unsaved {
			t.Errorf("%s: a rejected SET changed the save state: %+v", key, sim)
		}
	}
}

func TestSaveSetValues(t *testing.T) {
	vsw, client, _ := startSaveFake(t, "gsm7252ps", nil)
	oid := saveTestOids["gsm7252ps"].save
	if err := client.Set(context.Background(), snmp.SetVarbind{OID: oid, Value: 2, TypeLetter: "i"}); err != nil {
		t.Errorf("disable(2): %v", err)
	}
	if err := client.Set(context.Background(), snmp.SetVarbind{OID: oid, Value: 3, TypeLetter: "i"}); !errors.Is(err, model.ErrSNMP) {
		t.Errorf("3: error = %v, want it rejected", err)
	}
	if sim, _ := saveSim(vsw); sim.Requests != 0 {
		t.Errorf("%d save requests, want none", sim.Requests)
	}
}

func TestSaveConfigSavesTheRunningConfiguration(t *testing.T) {
	ctx := context.Background()
	for key := range saveTestOids {
		t.Run(key, func(t *testing.T) {
			vsw, _, w := startSaveFake(t, key, shortSave)
			if _, unsaved := saveSim(vsw); unsaved {
				t.Fatal("a fresh switch has unsaved changes")
			}
			if err := w.SetHostname(ctx, "changed", false); err != nil {
				t.Fatal(err)
			}
			if _, unsaved := saveSim(vsw); !unsaved {
				t.Fatal("a write left nothing unsaved")
			}

			got, err := w.SaveConfig(ctx, quickSave(), false)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Confirmed || !got.InProcessSeen() || got.WriteVerified || got.ModelKey != key ||
				got.StatusBefore != model.SaveComplete || got.StatusAfter() != model.SaveComplete {
				t.Errorf("result %+v", got)
			}
			sim, unsaved := saveSim(vsw)
			if unsaved || sim.Requests != 1 {
				t.Errorf("after the save: unsaved %v, %+v", unsaved, sim)
			}

			if err := w.SetHostname(ctx, "changed again", false); err != nil {
				t.Fatal(err)
			}
			if _, unsaved := saveSim(vsw); !unsaved {
				t.Error("a write after the save counts as saved")
			}
		})
	}
}

// The real durations, 5.8 s and 0.44 s, with the default timeouts.
func TestSaveConfigShowsTheObservedWindow(t *testing.T) {
	for key := range saveTestOids {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			_, _, w := startSaveFake(t, key, nil)
			var got model.SaveConfigResult
			// A stall of the test machine can hide the 0.44 s, so try again.
			for try := 0; try < 3 && !got.Confirmed; try++ {
				var err error
				if got, err = w.SaveConfig(context.Background(), snmp.DefaultSaveConfigTimeouts(), false); err != nil {
					t.Fatal(err)
				}
			}
			n := len(got.StatusesAfter)
			if !got.Confirmed || n < 2 || !slices.Equal(got.StatusesAfter[n-2:], []model.SaveConfigStatus{model.SaveInProcess, model.SaveComplete}) {
				t.Errorf("result %+v, want confirmed and ending 2, 3", got)
			}
		})
	}
}

func TestSaveConfigInstantSave(t *testing.T) {
	timeouts := quickSave()
	timeouts.Settle = 0
	for _, tt := range []struct {
		before    model.SaveConfigStatus
		confirmed bool
	}{{model.SaveComplete, false}, {model.SaveNotInitiated, true}} {
		vsw, _, w := startSaveFake(t, "gsm7252ps", func(c *SaveConfigSim) { c.InProcess, c.Status = 0, tt.before })
		got, err := w.SaveConfig(context.Background(), timeouts, false)
		if err != nil {
			t.Fatal(err)
		}
		if got.Confirmed != tt.confirmed || got.StatusBefore != tt.before || !slices.Equal(got.StatusesAfter, []model.SaveConfigStatus{model.SaveComplete}) {
			t.Errorf("from %s: %+v, want confirmed %v", tt.before, got, tt.confirmed)
		}
		if sim, _ := saveSim(vsw); sim.Requests != 1 {
			t.Errorf("%d requests, want 1", sim.Requests)
		}
	}
}

func TestSaveConfigFailuresLeaveTheChangeUnsaved(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name     string
		model    string
		prepare  func(*SaveConfigSim)
		want     string
		verify   bool
		requests int
	}{
		{"failed", "gsm7252ps", func(c *SaveConfigSim) { c.StatusOnSave = model.SaveFailed }, "FAILED", true, 1},
		{"stuck in process", "gsm7228ps", func(c *SaveConfigSim) { c.StatusOnSave = model.SaveInProcess }, "did not reach savingComplete", true, 1},
		{"stuck not initiated", "gsm7228ps", func(c *SaveConfigSim) { c.StatusOnSave = model.SaveNotInitiated }, "did not reach savingComplete", true, 1},
		{"refused", "gsm7252ps", func(c *SaveConfigSim) { c.Refuse = true }, saveTestOids["gsm7252ps"].save, false, 0},
		{"refused S3300", "gsm7228ps", func(c *SaveConfigSim) { c.Refuse = true }, saveTestOids["gsm7228ps"].save, false, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			vsw, _, w := startSaveFake(t, tt.model, tt.prepare)
			if err := w.SetHostname(ctx, "changed", false); err != nil {
				t.Fatal(err)
			}
			_, err := w.SaveConfig(ctx, quickSave(), false)
			var verr *model.WriteVerificationError
			if err == nil || errors.As(err, &verr) != tt.verify || errors.Is(err, model.ErrSNMP) == tt.verify {
				t.Fatalf("error = %v (verification error wanted: %v)", err, tt.verify)
			}
			for _, text := range []string{tt.want, "NOT known to be saved"} {
				if !strings.Contains(err.Error(), text) {
					t.Errorf("error %q does not say %q", err, text)
				}
			}
			if sim, unsaved := saveSim(vsw); !unsaved || sim.Requests != tt.requests {
				t.Errorf("unsaved %v with %d requests, want unsaved with %d", unsaved, sim.Requests, tt.requests)
			}
		})
	}
}

func TestSaveConfigRefusedOnOtherModels(t *testing.T) {
	for _, key := range []string{"m4300-24x", "m4300-16x", "gs728tpp"} {
		vsw, _, w := startSaveFake(t, key, nil)
		if _, err := w.SaveConfig(context.Background(), quickSave(), false); !errors.Is(err, model.ErrUnsupportedCapability) {
			t.Errorf("%s: error = %v, want ErrUnsupportedCapability", key, err)
		}
		if sim, unsaved := saveSim(vsw); sim.Requests != 0 || unsaved {
			t.Errorf("%s: the refusal reached the switch: %+v", key, sim)
		}
	}
}

// savedState is a switch whose configuration is saved.
func savedState(modelKey string) *State {
	st := BuildState(modelKey)
	st.saveNow()
	return st
}

// saveClock is a clock the test moves by hand.
type saveClock struct{ now time.Time }

func (c *saveClock) at(d time.Duration) { c.now = time.Unix(100, 0).Add(d) }

func newSaveClock(st *State) *saveClock {
	c := &saveClock{}
	c.at(0)
	st.SaveConfig.Clock = func() time.Time { return c.now }
	return c
}

// GET and GETNEXT see the status move with no write between them, and the
// configuration counts as saved only when the save ends.
func TestSaveStatusGoesCompleteInProcessCompleteOverTime(t *testing.T) {
	for key, window := range map[string]time.Duration{"gsm7252ps": 5800 * time.Millisecond, "gsm7228ps": 440 * time.Millisecond} {
		st := savedState(key)
		clock := newSaveClock(st)
		view := NewMibView(st)
		status, _ := oidToInts(saveTestOids[key].status)
		view.ApplyWrite(snmp.SysName, "changed")
		view.ApplyWrite(saveTestOids[key].save, 1)
		end := 130*time.Millisecond + window
		for _, step := range []struct {
			at    time.Duration
			value string
		}{
			{0, "3"}, {100 * time.Millisecond, "3"}, {140 * time.Millisecond, "2"}, {400 * time.Millisecond, "2"},
			{end - 10*time.Millisecond, "2"}, {end + 10*time.Millisecond, "3"}, {30 * time.Second, "3"},
		} {
			clock.at(step.at)
			got, ok := view.Get(status)
			if !ok || got.Value != step.value {
				t.Errorf("%s GET at %s = %+v, want %s", key, step.at, got, step.value)
			}
			next, ok := view.GetNext(status[:len(status)-1])
			if !ok || next.Value != step.value || !slices.Equal(next.OID, status) {
				t.Errorf("%s GETNEXT at %s = %+v, want %s", key, step.at, next, step.value)
			}
			if saved := step.at > end; st.Unsaved() == saved {
				t.Errorf("%s at %s: unsaved = %v", key, step.at, !saved)
			}
		}
	}
}

func TestAWriteDuringTheSaveIsNotSaved(t *testing.T) {
	st := savedState("gsm7228ps")
	clock := newSaveClock(st)
	st.ApplyWrite(saveTestOids["gsm7228ps"].save, 1)
	clock.at(200 * time.Millisecond)
	if got := st.SaveConfig.StatusNow(); got != model.SaveInProcess {
		t.Fatalf("status = %s, want in process", got)
	}
	st.ApplyWrite(snmp.SysName, "changed")
	clock.at(5 * time.Second)
	if got := st.SaveConfig.StatusNow(); got != model.SaveComplete || !st.Unsaved() {
		t.Errorf("status %s, unsaved %v; want complete with the late write unsaved", got, st.Unsaved())
	}
}

// SnmpFace undoes a rejected multi-varbind SET with Snapshot and Restore; a
// save in it must be undone too.
func TestRestoreUndoesASaveRequest(t *testing.T) {
	st := savedState("gsm7252ps")
	clock := newSaveClock(st)
	st.ApplyWrite(snmp.SysName, "changed")
	view := NewMibView(st)
	snap := view.SnapshotState()
	view.ApplyWrite(saveTestOids["gsm7252ps"].save, 1)
	view.RestoreState(snap)
	clock.at(time.Minute)
	if got := st.SaveConfig.StatusNow(); got != model.SaveComplete || st.SaveConfig.Requests != 0 || !st.Unsaved() {
		t.Errorf("after Restore: status %s, %+v; want no save", got, st.SaveConfig)
	}
}

// loseFirstSet relays UDP to target and calls lose with the first SET, which
// then gets no answer. lose decides whether target ever sees it.
func loseFirstSet(t *testing.T, target string, lose func(request []byte) error) string {
	t.Helper()
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { _ = front.Close(); <-done })
	go func() {
		defer close(done)
		dropped := false
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt, err := gosnmp.Default.SnmpDecodePacket(buf[:n])
			if err != nil {
				t.Errorf("relay: %v", err)
				return
			}
			if pkt.PDUType == gosnmp.SetRequest && !dropped {
				dropped = true
				if err := lose(buf[:n]); err != nil {
					t.Errorf("relay: %v", err)
				}
				continue
			}
			answer, err := askOnce(target, buf[:n])
			if err != nil {
				t.Errorf("relay: %v", err)
				return
			}
			_, _ = front.WriteTo(answer, from)
		}
	}()
	return front.LocalAddr().String()
}

func askOnce(target string, request []byte) ([]byte, error) {
	back, err := net.Dial("udp", target)
	if err != nil {
		return nil, err
	}
	defer func() { _ = back.Close() }()
	if err := back.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	if _, err := back.Write(request); err != nil {
		return nil, err
	}
	buf := make([]byte, 65536)
	n, err := back.Read(buf)
	return buf[:n], err
}

// startLossyFake is startSaveFake with a writer whose first SET gets no answer.
// If delivered is set, the switch gets that SET, and then delivered is called.
func startLossyFake(t *testing.T, prepare, delivered func(*SaveConfigSim)) (*VirtualSwitch, *snmp.Writer) {
	t.Helper()
	vsw, _, _ := startSaveFake(t, "gsm7252ps", prepare)
	target := fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort)
	relay := loseFirstSet(t, target, func(request []byte) error {
		if delivered == nil {
			return nil
		}
		_, err := askOnce(target, request)
		vsw.State.LockState()
		defer vsw.State.UnlockState()
		delivered(&vsw.State.SaveConfig)
		return err
	})
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	w, err := snmp.NewWriter(snmp.NewGoSNMPClient(relay, "public", snmp.WithTimeout(time.Second)), m)
	if err != nil {
		t.Fatal(err)
	}
	return vsw, w
}

// If the answer to the SET is lost, the client's retry makes the switch save a
// second time. The result describes that second save.
func TestSaveConfigLostAnswerSavesTwice(t *testing.T) {
	vsw, w := startLossyFake(t, shortSave, func(*SaveConfigSim) {})
	got, err := w.SaveConfig(context.Background(), quickSave(), false)
	if err != nil || !got.Confirmed {
		t.Errorf("%+v, %v; want confirmed", got, err)
	}
	if sim, unsaved := saveSim(vsw); sim.Requests != 2 || unsaved {
		t.Errorf("%d save requests, unsaved %v; want 2 and saved", sim.Requests, unsaved)
	}
}

// The first request is carried out, its answer is lost, and the retry is
// refused: the error must not say that nothing was saved.
func TestSaveConfigLostAnswerThenRefusedRetry(t *testing.T) {
	vsw, w := startLossyFake(t, shortSave, func(c *SaveConfigSim) { c.Refuse = true })
	_, err := w.SaveConfig(context.Background(), quickSave(), false)
	if !errors.Is(err, model.ErrSNMP) {
		t.Fatalf("error = %v, want ErrSNMP", err)
	}
	if !strings.Contains(err.Error(), "an earlier one may have been carried out") || strings.Contains(err.Error(), "nothing was saved") {
		t.Errorf("error %q does not allow for the first request", err)
	}
	if sim, _ := saveSim(vsw); sim.Requests != 1 {
		t.Errorf("%d save requests, want 1", sim.Requests)
	}
}

// A switch whose last save failed still reads savingFailed until it reacts to
// the new request, so the first read after the SET can be stale.
func TestSaveConfigGoodSaveAfterAnOldFailure(t *testing.T) {
	failedBefore := func(c *SaveConfigSim) {
		c.Status = model.SaveFailed
		c.InProcessDelay, c.InProcess = time.Second, 2*time.Second
	}
	check := func(t *testing.T, vsw *VirtualSwitch, w *snmp.Writer) {
		t.Helper()
		timeouts := snmp.DefaultSaveConfigTimeouts()
		got, err := w.SaveConfig(context.Background(), timeouts, false)
		want := []model.SaveConfigStatus{model.SaveFailed, model.SaveInProcess, model.SaveComplete}
		if err != nil || !got.Confirmed || !slices.Equal(got.StatusesAfter, want) {
			t.Errorf("%+v, %v; want confirmed after %v", got, err, want)
		}
		if sim, _ := saveSim(vsw); sim.Requests != 1 {
			t.Errorf("%d save requests, want 1", sim.Requests)
		}
	}
	t.Run("late", func(t *testing.T) {
		vsw, _, w := startSaveFake(t, "gsm7252ps", failedBefore)
		check(t, vsw, w)
	})
	t.Run("first request lost", func(t *testing.T) {
		vsw, w := startLossyFake(t, failedBefore, nil)
		check(t, vsw, w)
	})
}

// A change over any protocol has to be saved, and a save over the CLI counts
// for the change made over SNMP.
func TestUnsavedCountsEveryProtocol(t *testing.T) {
	st := savedState("gsm7252ps")
	face, _ := newTestCliFace(t, "gsm7252ps", st)
	if st.Unsaved() {
		t.Fatal("a fresh switch has unsaved changes")
	}
	cliRun(t, face, "configure", "interface 1/0/6", "shutdown", "end")
	if !st.Unsaved() {
		t.Error("a CLI write left nothing unsaved")
	}
	if _, err := face.RunWriteMemory(context.Background(), "write memory", false); err != nil {
		t.Fatal(err)
	}
	if st.Unsaved() {
		t.Error("write memory did not save the configuration")
	}
	st.Mgmt.Address = "192.0.2.9" // as an HTTP or direct change would
	if !st.Unsaved() {
		t.Error("a direct change left nothing unsaved")
	}
}

// A change that is undone leaves nothing to save, whichever way it was undone.
func TestUndoneChangeIsNotUnsaved(t *testing.T) {
	const port = 5 // in no VLAN 4, and without its untagged bit
	st := savedState("gsm7252ps")
	face, _ := newTestCliFace(t, "gsm7252ps", st)
	if st.Vlans[4].Untagged[port] || st.Vlans[4].Member[port] {
		t.Fatal("port 5 is in VLAN 4")
	}
	cliRun(t, face, "configure", "interface 1/0/5", "vlan participation include 4", "end")
	if !st.Unsaved() {
		t.Error("the membership left nothing unsaved")
	}
	cliRun(t, face, "configure", "interface 1/0/5", "vlan participation exclude 4", "end")
	if !st.Vlans[4].Untagged[port] {
		t.Error("excluding the port cleared its untagged bit")
	}
	if st.Unsaved() {
		t.Error("the membership is still unsaved after it was undone")
	}
	st.Vlans[4].Member[port] = false
	st.Syslog.Collectors = append([]SyslogCollectorSim{}, st.Syslog.Collectors...)
	if st.Unsaved() {
		t.Error("false and a missing entry count as different")
	}
}

// The slow SNMP save must not finish by storing what it saw before the CLI
// saved something newer.
func TestWriteMemoryDuringAnSNMPSave(t *testing.T) {
	st := savedState("gsm7252ps")
	clock := newSaveClock(st)
	face, _ := newTestCliFace(t, "gsm7252ps", st)
	st.ApplyWrite(saveTestOids["gsm7252ps"].save, 1)
	st.ApplyWrite(snmp.SysName, "changed")
	if _, err := face.RunWriteMemory(context.Background(), "write memory", false); err != nil {
		t.Fatal(err)
	}
	clock.at(time.Minute)
	if st.Unsaved() {
		t.Error("the SNMP save replaced the newer one")
	}
}
