package virtual

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

var accessModels = []string{"gsm7252ps", "gsm7228ps", "m4300-24x", "m4300-16x"}

// spoiler is a client that a test can make fail. before runs before each SET, by its
// number from 1. An error from it is returned; send says whether the SET goes out.
type spoiler struct {
	*snmp.GoSNMPClient
	sets   int
	before func(n int) (send bool, err error)
}

func (s *spoiler) SetMany(ctx context.Context, vbs []snmp.SetVarbind) error {
	s.sets++
	send, err := true, error(nil)
	if s.before != nil {
		send, err = s.before(s.sets)
	}
	if send {
		if sent := s.GoSNMPClient.SetMany(ctx, vbs); err == nil {
			err = sent
		}
	}
	return err
}

func (s *spoiler) Set(ctx context.Context, vb snmp.SetVarbind) error {
	return s.SetMany(ctx, []snmp.SetVarbind{vb})
}

type accessFake struct {
	*VirtualSwitch
	client *spoiler
	writer *snmp.Writer
}

// newAccessFake starts a switch whose first community, test-rw, is the writer's own.
func newAccessFake(t *testing.T, key string, more ...SNMPCommunitySim) *accessFake {
	t.Helper()
	sw, err := NewVirtualSwitch(key, WithCommunity("test-rw"))
	if err != nil {
		t.Fatal(err)
	}
	sw.State.SNMPCommunities = append(sw.State.SNMPCommunities, more...)
	sw.State.saveNow()
	if err := sw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Stop() })
	f := &accessFake{VirtualSwitch: sw}
	f.client = &spoiler{GoSNMPClient: f.dial("test-rw")}
	if f.writer, err = snmp.NewWriter(f.client, sw.modelInfo); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *accessFake) dial(community string) *snmp.GoSNMPClient {
	return snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", f.Host, f.SnmpPort), community, snmp.WithTimeout(400*time.Millisecond), snmp.WithRetries(0))
}

func (f *accessFake) unsaved() bool {
	f.State.LockState()
	defer f.State.UnlockState()
	return f.State.Unsaved()
}

func (f *accessFake) list() []SNMPCommunitySim {
	f.State.LockState()
	defer f.State.UnlockState()
	return slices.Clone(f.State.SNMPCommunities)
}

func (f *accessFake) change(change func(st *State)) {
	f.State.LockState()
	defer f.State.UnlockState()
	change(f.State)
}

func testCommunity(index int, name, address, mask string, access, status int) SNMPCommunitySim {
	return SNMPCommunitySim{Index: index, Name: name, Address: address, Mask: mask, Access: access, Status: status}
}

func openTest(index int, name string, access int) SNMPCommunitySim {
	return testCommunity(index, name, "0.0.0.0", "0.0.0.0", access, 1)
}

func namesHidden(t *testing.T, what string, v ...any) {
	t.Helper()
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if text := fmt.Sprintf(format, v...); strings.Contains(text, "test-r") || strings.Contains(text, "test-new") {
			t.Errorf("%s shows a name: %s", what, text)
		}
	}
}

func TestSNMPAccessOnEveryModel(t *testing.T) {
	ctx := context.Background()
	for _, key := range accessModels {
		t.Run(key, func(t *testing.T) {
			f := newAccessFake(t, key, testCommunity(4, "test-ro", "192.0.2.0", "255.255.255.0", 1, 2))
			reader, err := snmp.NewReader(f.dial("test-rw"), f.modelInfo)
			if err != nil {
				t.Fatal(err)
			}
			got, err := reader.GetSNMPAccess(ctx)
			if err != nil || len(got.Communities) != 2 {
				t.Fatalf("%v, %v", got, err)
			}
			namesHidden(t, "the list", got)
			first, second := got.Communities[0], got.Communities[1]
			if !first.Open() || !*first.ThisConnection || first.Name.Reveal() != "test-rw" {
				t.Errorf("first = %+v", first)
			}
			if second.Position != 4 || second.AllowFrom != "192.0.2.0/24" || second.State != model.SNMPCommunityNotInService || *second.ThisConnection {
				t.Errorf("second = %+v", second)
			}
			if len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "position 1 is read-write and open to every address") {
				t.Errorf("warnings = %q", got.Warnings)
			}
			if (got.Users != nil) != (key == "gsm7228ps") {
				t.Errorf("users = %v", got.Users)
			}

			// Add, change and remove, each in the MIB's order.
			added, err := f.writer.AddSNMPCommunity(ctx, model.NewSNMPCommunityName("test-new"),
				model.SNMPCommunitySettings{Access: model.SNMPReadWrite, AllowFrom: "any"}, false)
			if err != nil || added.After.Position != 2 || !added.After.Open() || f.client.sets != 3 {
				t.Fatalf("add: %v, %v after %d requests", added, err, f.client.sets)
			}
			if all := strings.Join(added.Warnings, "\n"); !strings.Contains(all, "open to every address") || !strings.Contains(all, "without encryption") || !strings.Contains(all, "not saved") {
				t.Errorf("add warns %q", all)
			}
			if !f.unsaved() {
				t.Error("the fake counts the new community as saved")
			}
			changed, err := f.writer.ChangeSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(2)},
				model.SNMPCommunitySettings{AllowFrom: "192.0.2.9"}, false)
			if err != nil || !changed.Changed || changed.Before.AllowFrom != "any" || changed.After.AllowFrom != "192.0.2.9" || changed.After.Access != model.SNMPReadWrite {
				t.Fatalf("change: %v, %v", changed, err)
			}
			sets := f.client.sets
			if again, err := f.writer.ChangeSNMPCommunity(ctx, model.SNMPCommunityRef{Name: model.NewSNMPCommunityName("test-new")},
				model.SNMPCommunitySettings{AllowFrom: "192.0.2.9/32"}, false); err != nil || again.Changed || f.client.sets != sets {
				t.Errorf("the same again: %v, %v", again, err)
			}
			removed, err := f.writer.RemoveSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(2)}, false)
			if err != nil || removed.After != nil || removed.Before.Position != 2 || removed.Before.NameLength != 8 || len(f.list()) != 2 {
				t.Errorf("remove: %v, %v", removed, err)
			}
			if f.unsaved() {
				t.Error("the fake is not as it was at the start")
			}
			namesHidden(t, "a result", added, changed, removed)
		})
	}
}

func TestSNMPAccessWhereThereIsNone(t *testing.T) {
	ctx := context.Background()
	for _, key := range []string{"gs728tpp", "m7300", "xs748t"} {
		f := newAccessFake(t, key)
		_, err := f.writer.AddSNMPCommunity(ctx, model.NewSNMPCommunityName("test-new"), model.SNMPCommunitySettings{Access: model.SNMPReadOnly, AllowFrom: "any"}, true)
		if !errors.Is(err, model.ErrUnsupportedCapability) || f.client.sets != 0 {
			t.Errorf("%s: %v", key, err)
		}
	}
	// A firmware without the table, and one whose table does not fit the MIB.
	f := newAccessFake(t, "gsm7252ps")
	missing := &emptyWalk{f.client}
	w, err := snmp.NewWriter(missing, f.modelInfo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.RemoveSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(1)}, true); !errors.Is(err, model.ErrUnsupportedCapability) {
		t.Errorf("no table: %v", err)
	}
	f.change(func(st *State) { st.SNMPCommunities = append(st.SNMPCommunities, openTest(2, "test-ro", 7)) })
	if _, err := f.writer.RemoveSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(2)}, true); !errors.Is(err, model.ErrSNMP) || f.client.sets != 0 {
		t.Errorf("unknown access: %v", err)
	}
}

type emptyWalk struct{ *spoiler }

func (emptyWalk) Walk(context.Context, string) ([]snmp.Row, error) { return nil, nil }

func TestSNMPCommunityRefusals(t *testing.T) {
	ctx := context.Background()
	name := model.NewSNMPCommunityName
	add := func(n string, access model.SNMPAccessMode, from string) func(*snmp.Writer) error {
		return func(w *snmp.Writer) error {
			_, err := w.AddSNMPCommunity(ctx, name(n), model.SNMPCommunitySettings{Access: access, AllowFrom: from}, true)
			return err
		}
	}
	change := func(ref model.SNMPCommunityRef, s model.SNMPCommunitySettings, force bool) func(*snmp.Writer) error {
		return func(w *snmp.Writer) error { _, err := w.ChangeSNMPCommunity(ctx, ref, s, force); return err }
	}
	remove := func(ref model.SNMPCommunityRef, force bool) func(*snmp.Writer) error {
		return func(w *snmp.Writer) error { _, err := w.RemoveSNMPCommunity(ctx, ref, force); return err }
	}
	readOnly := model.SNMPCommunitySettings{Access: model.SNMPReadOnly}
	at := func(position int) model.SNMPCommunityRef {
		return model.SNMPCommunityRef{Position: model.Ptr(position)}
	}
	ro, off := openTest(2, "test-ro", 1), testCommunity(3, "test-ro3", "0.0.0.0", "0.0.0.0", 1, 3)
	full := []SNMPCommunitySim{ro, openTest(3, "test-ro3", 1), openTest(4, "test-ro4", 1), openTest(5, "test-ro5", 1), openTest(6, "test-ro6", 1)}
	for _, tc := range []struct {
		name string
		more []SNMPCommunitySim
		do   func(*snmp.Writer) error
		kind error
		says string
	}{
		{"add an empty name", nil, add("", model.SNMPReadOnly, "any"), model.ErrConfig, "1 to 16"},
		{"add a long name", nil, add("test-ro-0123456789", model.SNMPReadOnly, "any"), model.ErrConfig, "this one has 18"},
		{"add a twin", []SNMPCommunitySim{ro}, add("test-ro", model.SNMPReadOnly, "any"), model.ErrConfig, "already, at position 2"},
		{"add without access", nil, add("test-new", "", "any"), model.ErrConfig, "needs its access"},
		{"add without address", nil, add("test-new", model.SNMPReadOnly, ""), model.ErrConfig, "needs its access"},
		{"add with a wrong access", nil, add("test-new", "all", "any"), model.ErrConfig, "unknown SNMP access"},
		{"add with a wrong mask", nil, add("test-new", model.SNMPReadOnly, "192.0.2.1/24"), model.ErrConfig, "outside its mask"},
		{"add to a full list", full, add("test-new", model.SNMPReadOnly, "any"), model.ErrConfig, "manual allows 6"},
		{"change nothing", []SNMPCommunitySim{ro}, change(at(2), model.SNMPCommunitySettings{}, true), model.ErrConfig, "nothing to change"},
		{"change without a name", nil, change(model.SNMPCommunityRef{}, readOnly, true), model.ErrConfig, "by its position"},
		{"change with both", nil, change(model.SNMPCommunityRef{Position: model.Ptr(1), Name: name("test-rw")}, readOnly, true), model.ErrConfig, "not by both"},
		{"change the own", []SNMPCommunitySim{openTest(2, "test-rw2", 2)}, change(at(1), readOnly, true), model.ErrLockOut, "force does not help"},
		{"remove the own", []SNMPCommunitySim{openTest(2, "test-rw2", 2)}, remove(at(1), false), model.ErrLockOut, "this connection itself uses it. Nothing was sent"},
		{"remove the own and last", []SNMPCommunitySim{ro}, remove(at(1), false), model.ErrLockOut, "it is the last one with write access"},
		{"remove what is gone", nil, remove(at(5), true), model.ErrConfig, "no SNMP community at position 5"},
		{"remove an unknown name", nil, remove(model.SNMPCommunityRef{Name: name("test-ro")}, true), model.ErrConfig, "with this name"},
		{"remove an inactive one", []SNMPCommunitySim{off}, remove(at(3), true), model.ErrConfig, "is not active"},
		{"change an inactive one", []SNMPCommunitySim{off}, change(at(3), readOnly, true), model.ErrConfig, "is not active"},
		{"a name that is there twice", []SNMPCommunitySim{ro, openTest(3, "test-ro", 1)}, remove(at(3), true), model.ErrSNMP, "in the list twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAccessFake(t, "m4300-24x", tc.more...)
			before := f.list()
			err := tc.do(f.writer)
			if !errors.Is(err, tc.kind) || !strings.Contains(err.Error(), tc.says) || f.client.sets != 0 || !slices.Equal(f.list(), before) {
				t.Errorf("%v after %d requests", err, f.client.sets)
			}
			namesHidden(t, "the error", err)
		})
	}
}

// The community that the program reads with needs force, and so does a last read-write
// one that is not the writer's own as far as it knows.
func TestSNMPCommunityLockOutThroughOthers(t *testing.T) {
	ctx := context.Background()
	f := newAccessFake(t, "gsm7252ps", openTest(2, "test-ro", 1))
	for _, tc := range []struct {
		name  string
		uses  func(model.SNMPCommunityName) *bool
		wants string
	}{
		{"it reads with it", func(n model.SNMPCommunityName) *bool { return model.Ptr(n.Reveal() == "test-ro") }, "this program reads with it"},
		{"not known", func(model.SNMPCommunityName) *bool { return nil }, "not known whether this program reads with it"},
	} {
		w, err := snmp.NewWriter(f.client, f.modelInfo, snmp.WithReadCommunity(tc.uses))
		if err != nil {
			t.Fatal(err)
		}
		_, changeErr := w.ChangeSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(2)}, model.SNMPCommunitySettings{AllowFrom: "192.0.2.7"}, false)
		_, removeErr := w.RemoveSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(2)}, false)
		for _, err := range []error{changeErr, removeErr} {
			if !errors.Is(err, model.ErrLockOut) || !strings.Contains(err.Error(), tc.wants) || f.client.sets != 0 {
				t.Errorf("%s: %v", tc.name, err)
			}
		}
	}
	// The last read-write one. A community that is not active, or that nobody may be able
	// to use, is not another one.
	own, err := snmp.NewWriter(&spoiler{GoSNMPClient: f.dial("test-ro")}, f.modelInfo)
	if err != nil {
		t.Fatal(err)
	}
	for what, other := range map[string]SNMPCommunitySim{
		"none": openTest(3, "test-r3", 1), "not active": testCommunity(3, "test-r3", "0.0.0.0", "0.0.0.0", 2, 2),
		"nobody": testCommunity(3, "test-r3", "192.0.2.7", "255.0.0.0", 2, 1), "an empty mask": testCommunity(3, "test-r3", "192.0.2.7", "0.0.0.0", 2, 1),
	} {
		f.change(func(st *State) { st.SNMPCommunities = append(st.SNMPCommunities[:2:2], other) })
		_, removeErr := own.RemoveSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(1)}, false)
		_, readOnlyErr := own.ChangeSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(1)}, model.SNMPCommunitySettings{Access: model.SNMPReadOnly}, false)
		_, addressErr := own.ChangeSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(1)}, model.SNMPCommunitySettings{AllowFrom: "192.0.2.7"}, false)
		for _, err := range []error{removeErr, readOnlyErr, addressErr} {
			if !errors.Is(err, model.ErrLockOut) || !strings.Contains(err.Error(), "last one with write access") {
				t.Errorf("weaken the last read-write one, other is %s: %v", what, err)
			}
		}
	}
	f.change(func(st *State) { st.SNMPCommunities = st.SNMPCommunities[:2] })
	// A client that does not tell which community it uses.
	w, err := snmp.NewWriter(struct{ snmp.WriteClient }{f.client}, f.modelInfo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.RemoveSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(2)}, false); !errors.Is(err, model.ErrLockOut) || !strings.Contains(err.Error(), "not known whether this connection") {
		t.Errorf("an unknown client: %v", err)
	}
	for position := 1; position <= 2; position++ {
		_, err := w.ChangeSNMPCommunity(ctx, model.SNMPCommunityRef{Position: &position}, model.SNMPCommunitySettings{AllowFrom: "192.0.2.7"}, true)
		if !errors.Is(err, model.ErrLockOut) || !strings.Contains(err.Error(), "not known which community this connection itself uses") || f.client.sets != 0 {
			t.Errorf("change position %d with an unknown client: %v", position, err)
		}
	}
	if _, err := w.RemoveSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(2)}, true); err != nil || len(f.list()) != 1 {
		t.Errorf("with force: %v", err)
	}
}

// On a switch that hides the names, a change could take the connection's own community
// out of service for good.
func TestSNMPCommunitiesWithHiddenNames(t *testing.T) {
	ctx := context.Background()
	for _, more := range [][]SNMPCommunitySim{nil, {openTest(2, "test-ro", 1)}} {
		f := newAccessFake(t, "gsm7252ps", more...)
		f.change(func(st *State) { st.HideCommunityNames = true })
		reader, err := snmp.NewReader(f.client, f.modelInfo)
		if err != nil {
			t.Fatal(err)
		}
		got, err := reader.GetSNMPAccess(ctx)
		if err != nil || got.Communities[0].ThisConnection != nil || !strings.Contains(strings.Join(got.Warnings, "\n"), "seems to hide the names") ||
			!strings.Contains(strings.Join(got.Warnings, "\n"), "The backend ssh, telnet or console may be another way") {
			t.Errorf("list: %v, %v", got, err)
		}
		before := f.list()
		_, changeErr := f.writer.ChangeSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(1)}, model.SNMPCommunitySettings{AllowFrom: "192.0.2.0/24"}, true)
		_, removeErr := f.writer.RemoveSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(1)}, false)
		_, addErr := f.writer.AddSNMPCommunity(ctx, model.NewSNMPCommunityName("test-new"), model.SNMPCommunitySettings{Access: model.SNMPReadOnly, AllowFrom: "any"}, true)
		wants := []string{"not known which community this connection itself uses", "not known whether this connection itself uses it", "could not be found again"}
		if more != nil {
			wants[0], wants[1] = "in the list twice", "in the list twice"
		}
		for i, err := range []error{changeErr, removeErr, addErr} {
			if err == nil || !strings.Contains(err.Error(), wants[i]) || !strings.Contains(err.Error(), "Nothing was sent") && i != 1 ||
				(i != 1 || more != nil) && !strings.Contains(err.Error(), "The backend ssh, telnet or console may be another way") || strings.Contains(err.Error(), "does not fit") {
				t.Errorf("%d communities: %v, want %q", len(before), err, wants[i])
			}
		}
		if f.client.sets != 0 || !slices.Equal(f.list(), before) {
			t.Errorf("%d requests were sent", f.client.sets)
		}
	}
}

// If only the write community shows its name, the one that the program reads with can be
// any of the others.
func TestSNMPCommunitiesWithSomeHiddenNames(t *testing.T) {
	ctx := context.Background()
	f := newAccessFake(t, "gsm7228ps", openTest(2, "test-ro", 1))
	f.change(func(st *State) { st.HideCommunityNames, st.ShownCommunities = true, []int{1} })
	w, err := snmp.NewWriter(f.client, f.modelInfo, snmp.WithReadCommunity(func(n model.SNMPCommunityName) *bool {
		return model.Ptr(n.Reveal() == "test-ro")
	}))
	if err != nil {
		t.Fatal(err)
	}
	ref := model.SNMPCommunityRef{Position: model.Ptr(2)}
	settings := model.SNMPCommunitySettings{AllowFrom: "192.0.2.7"}
	_, changeErr := w.ChangeSNMPCommunity(ctx, ref, settings, false)
	_, removeErr := w.RemoveSNMPCommunity(ctx, ref, false)
	for _, err := range []error{changeErr, removeErr} {
		if !errors.Is(err, model.ErrLockOut) || !strings.Contains(err.Error(), "not known whether this program reads with it") || f.client.sets != 0 {
			t.Errorf("without force: %v", err)
		}
	}
	if got, err := w.ChangeSNMPCommunity(ctx, ref, settings, true); err != nil || got.After.AllowFrom != "192.0.2.7" {
		t.Errorf("with force: %v, %v", got, err)
	}
}

// Two entries that look like the connection's own do not tell which one it is.
func TestSNMPCommunityChangeWithTwoOfItsOwn(t *testing.T) {
	f := newAccessFake(t, "gsm7228ps", openTest(2, "test-ro", 1), openTest(3, "test-rw", 2))
	_, err := f.writer.ChangeSNMPCommunity(context.Background(), model.SNMPCommunityRef{Position: model.Ptr(2)}, model.SNMPCommunitySettings{AllowFrom: "192.0.2.7"}, true)
	if !errors.Is(err, model.ErrLockOut) || !strings.Contains(err.Error(), "not known which community this connection itself uses") ||
		!strings.Contains(err.Error(), "every login to the web UI saves the configuration") || f.client.sets != 0 {
		t.Errorf("%v", err)
	}
}

// Force lifts every reason, so the error has them all.
func TestSNMPCommunityRefusalGivesEveryReason(t *testing.T) {
	ctx := context.Background()
	narrow := testCommunity(2, "test-ro", "192.0.2.0", "255.255.255.0", 1, 1)
	f := newAccessFake(t, "gsm7252ps", narrow)
	reads := snmp.WithReadCommunity(func(n model.SNMPCommunityName) *bool { return model.Ptr(n.Reveal() == "test-ro") })
	w, err := snmp.NewWriter(f.client, f.modelInfo, reads)
	if err != nil {
		t.Fatal(err)
	}
	ref := model.SNMPCommunityRef{Position: model.Ptr(2)}
	settings := model.SNMPCommunitySettings{Access: model.SNMPReadWrite, AllowFrom: "any", RefuseMore: true}
	_, err = w.ChangeSNMPCommunity(ctx, ref, settings, false)
	if !errors.Is(err, model.ErrMoreAccess) || !errors.Is(err, model.ErrLockOut) || f.client.sets != 0 {
		t.Fatalf("%v", err)
	}
	for _, reason := range []string{"would make it read-write", "would open it to every address", "this program reads with it", "force=true"} {
		if !strings.Contains(err.Error(), reason) {
			t.Errorf("change: no %q in %v", reason, err)
		}
	}
	if _, err := w.ChangeSNMPCommunity(ctx, ref, settings, true); err != nil {
		t.Errorf("with force: %v", err)
	}
	// A removal, by a connection that reads with test-rw as well.
	own, err := snmp.NewWriter(&spoiler{GoSNMPClient: f.dial("test-rw")}, f.modelInfo,
		snmp.WithReadCommunity(func(n model.SNMPCommunityName) *bool { return model.Ptr(n.Reveal() == "test-rw") }))
	if err != nil {
		t.Fatal(err)
	}
	f.change(func(st *State) { st.SNMPCommunities[1] = narrow })
	_, err = own.RemoveSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(1)}, false)
	for _, reason := range []string{"this connection itself uses it", "this program reads with it", "last one with write access"} {
		if err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("remove: no %q in %v", reason, err)
		}
	}
}

// Whatever gives write access to some addresses says so in the result.
func TestSNMPCommunityResultTellsOfWriteAccess(t *testing.T) {
	ctx := context.Background()
	const says = "that could not before"
	off := testCommunity(2, "test-r2", "192.0.2.0", "255.255.255.0", 2, 3)
	f := newAccessFake(t, "gsm7252ps", off)
	ref := model.SNMPCommunityRef{Position: model.Ptr(2), Inactive: true}
	got, err := f.writer.ChangeSNMPCommunity(ctx, ref, model.SNMPCommunitySettings{}, false)
	if err != nil || !strings.Contains(strings.Join(got.Warnings, "\n"), says) {
		t.Errorf("turned on: %v, %v", got, err)
	}
	f.change(func(st *State) { st.SNMPCommunities[1] = off })
	if got, err = f.writer.ChangeSNMPCommunity(ctx, ref, model.SNMPCommunitySettings{Access: model.SNMPReadOnly}, false); err != nil || strings.Contains(strings.Join(got.Warnings, "\n"), says) {
		t.Errorf("turned on as read-only: %v, %v", got, err)
	}
	for access, warns := range map[model.SNMPAccessMode]bool{model.SNMPReadWrite: true, model.SNMPReadOnly: false} {
		got, err := f.writer.AddSNMPCommunity(ctx, model.NewSNMPCommunityName("test-new"+string(access[5])), model.SNMPCommunitySettings{Access: access, AllowFrom: "128.0.0.0/1"}, false)
		if err != nil || strings.Contains(strings.Join(got.Warnings, "\n"), says) != warns {
			t.Errorf("added %s: %v, %v", access, got, err)
		}
	}
}

func TestWiderSNMPCommunityWarns(t *testing.T) {
	ctx := context.Background()
	f := newAccessFake(t, "gsm7252ps", testCommunity(2, "test-r2", "192.0.2.0", "255.255.255.0", 2, 1))
	for _, tc := range []struct {
		from  string
		warns bool
	}{{"128.0.0.0/1", true}, {"192.0.2.0/24", false}} {
		got, err := f.writer.ChangeSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(2)}, model.SNMPCommunitySettings{AllowFrom: tc.from}, false)
		if err != nil || strings.Contains(strings.Join(got.Warnings, "\n"), "that could not before") != tc.warns {
			t.Errorf("%s: %v, %v", tc.from, got, err)
		}
	}
}

// Without a client that tells which community it uses, only the length of the list shows
// that a new one is there under another name.
func TestAddedCommunityUnderAnotherName(t *testing.T) {
	f := newAccessFake(t, "gsm7252ps")
	f.change(func(st *State) { st.HideCommunityNames = true })
	w, err := snmp.NewWriter(struct{ snmp.WriteClient }{f.client}, f.modelInfo)
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.AddSNMPCommunity(context.Background(), model.NewSNMPCommunityName("test-new"), model.SNMPCommunitySettings{Access: model.SNMPReadOnly, AllowFrom: "any"}, false)
	if err == nil || !strings.Contains(err.Error(), "one community more than before") || len(f.list()) != 2 {
		t.Errorf("%v, %v", err, f.list())
	}
}

func TestSNMPCommunityRefusesToGiveMore(t *testing.T) {
	ctx := context.Background()
	narrow := testCommunity(2, "test-ro", "192.0.2.0", "255.255.255.0", 1, 1)
	off := testCommunity(2, "test-ro", "0.0.0.0", "0.0.0.0", 2, 2)
	rw := model.SNMPReadWrite
	for _, tc := range []struct {
		name string
		c    SNMPCommunitySim
		s    model.SNMPCommunitySettings
		says string // "" if it is allowed
	}{
		{"read-write", narrow, model.SNMPCommunitySettings{Access: rw}, "would make it read-write"},
		{"every address", narrow, model.SNMPCommunitySettings{AllowFrom: "any"}, "would open it to every address"},
		{"both", narrow, model.SNMPCommunitySettings{Access: rw, AllowFrom: "any"}, "read-write and would open"},
		{"turn it on", off, model.SNMPCommunitySettings{}, "read-write and would open"},
		{"turn it on with less", off, model.SNMPCommunitySettings{Access: model.SNMPReadOnly, AllowFrom: "192.0.2.7"}, ""},
		{"another address", narrow, model.SNMPCommunitySettings{AllowFrom: "192.0.2.7"}, ""},
		{"half of all addresses", testCommunity(2, "test-ro", "192.0.2.0", "255.255.255.0", 2, 1), model.SNMPCommunitySettings{AllowFrom: "128.0.0.0/1"}, "would let addresses change the switch that could not"},
		{"a little wider", testCommunity(2, "test-ro", "192.0.2.0", "255.255.255.0", 2, 1), model.SNMPCommunitySettings{AllowFrom: "192.0.2.0/23"}, "would let addresses change the switch that could not"},
		{"another network", testCommunity(2, "test-ro", "192.0.2.0", "255.255.255.0", 2, 1), model.SNMPCommunitySettings{AllowFrom: "198.51.100.0/24"}, "would let addresses change the switch that could not"},
		{"part of it", testCommunity(2, "test-ro", "192.0.2.0", "255.255.255.0", 2, 1), model.SNMPCommunitySettings{AllowFrom: "192.0.2.128/25"}, ""},
		{"wider but read-only", narrow, model.SNMPCommunitySettings{AllowFrom: "128.0.0.0/1"}, ""},
		{"it is so already", openTest(2, "test-ro", 2), model.SNMPCommunitySettings{Access: rw, AllowFrom: "192.0.2.7"}, ""},
	} {
		f := newAccessFake(t, "gsm7252ps", tc.c)
		tc.s.RefuseMore = true
		ref := model.SNMPCommunityRef{Position: model.Ptr(2), Inactive: true}
		_, err := f.writer.ChangeSNMPCommunity(ctx, ref, tc.s, false)
		if tc.says == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if !errors.Is(err, model.ErrMoreAccess) || !errors.Is(err, model.ErrProtectedPort) || !strings.Contains(err.Error(), tc.says) || f.client.sets != 0 {
			t.Errorf("%s: %v", tc.name, err)
		}
		if _, err := f.writer.ChangeSNMPCommunity(ctx, ref, tc.s, true); err != nil {
			t.Errorf("%s with force: %v", tc.name, err)
		}
	}
}

func TestSNMPCommunityAtPositionZero(t *testing.T) {
	ctx := context.Background()
	f := newAccessFake(t, "gsm7252ps", openTest(0, "test-ro", 1))
	ref := model.SNMPCommunityRef{Position: model.Ptr(0)}
	got, err := f.writer.ChangeSNMPCommunity(ctx, ref, model.SNMPCommunitySettings{AllowFrom: "192.0.2.7"}, false)
	if err != nil || got.After.Position != 0 || got.After.AllowFrom != "192.0.2.7" {
		t.Errorf("change: %v, %v", got, err)
	}
	if _, err := f.writer.RemoveSNMPCommunity(ctx, ref, false); err != nil || len(f.list()) != 1 {
		t.Errorf("remove: %v", err)
	}
}

func TestSNMPCommunityWithAnEmptyMask(t *testing.T) {
	f := newAccessFake(t, "gsm7252ps", testCommunity(2, "test-r2", "192.0.2.7", "0.0.0.0", 2, 1), testCommunity(3, "test-r3", "192.0.2.7", "0.0.0.0", 1, 1))
	reader, err := snmp.NewReader(f.client, f.modelInfo)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.GetSNMPAccess(context.Background())
	if err != nil || got.Communities[1].AllowFrom != "192.0.2.7 mask 0.0.0.0" || len(got.Warnings) != 2 ||
		!strings.Contains(got.Warnings[1], "position 2 is read-write and has an address with the mask 0.0.0.0") {
		t.Errorf("%v, %v", got, err)
	}
}

// The settings are looked at once more after the community was turned on.
func TestSNMPCommunityThatTurnsOnWithOtherSettings(t *testing.T) {
	f := newAccessFake(t, "gsm7252ps")
	f.client.before = func(n int) (bool, error) {
		if n == 3 {
			f.change(func(st *State) { st.SNMPCommunities[1].Access = 2 })
		}
		return true, nil
	}
	_, err := f.writer.AddSNMPCommunity(context.Background(), model.NewSNMPCommunityName("test-new"), model.SNMPCommunitySettings{Access: model.SNMPReadOnly, AllowFrom: "192.0.2.7"}, false)
	var verify *model.WriteVerificationError
	if !errors.As(err, &verify) || !strings.Contains(err.Error(), "position 2 (read-write, from 192.0.2.7, active, name of 8 characters), which can be used") {
		t.Errorf("%v", err)
	}
}

func TestRemovingTheOwnCommunityIsNotKnown(t *testing.T) {
	f := newAccessFake(t, "gsm7252ps", openTest(2, "test-ro", 1))
	start := time.Now()
	_, err := f.writer.RemoveSNMPCommunity(context.Background(), model.SNMPCommunityRef{Position: model.Ptr(1)}, true)
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("took %s: the list was asked for again and again, though nobody can answer", took)
	}
	if err == nil || !strings.Contains(err.Error(), "NOT KNOWN") || len(f.list()) != 1 {
		t.Errorf("%v, %v", err, f.list())
	}
	namesHidden(t, "the error", err)
}

// A step that fails leaves what the error says, and nothing is cleaned up by guess.
func TestSNMPCommunityStepsThatFail(t *testing.T) {
	ctx := context.Background()
	refused := errors.New("refused")
	ro := openTest(2, "test-ro", 1)
	add := func(w *snmp.Writer) (model.SNMPCommunityResult, error) {
		return w.AddSNMPCommunity(ctx, model.NewSNMPCommunityName("test-new"), model.SNMPCommunitySettings{Access: model.SNMPReadOnly, AllowFrom: "192.0.2.7"}, false)
	}
	change := func(w *snmp.Writer) (model.SNMPCommunityResult, error) {
		return w.ChangeSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(2)}, model.SNMPCommunitySettings{AllowFrom: "192.0.2.7"}, false)
	}
	remove := func(w *snmp.Writer) (model.SNMPCommunityResult, error) {
		return w.RemoveSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(2)}, false)
	}
	for _, tc := range []struct {
		name     string
		do       func(*snmp.Writer) (model.SNMPCommunityResult, error)
		fails    int  // number of the request
		sent     bool // it reached the switch all the same
		says     string
		statuses []int
	}{
		{"add, creating", add, 1, false, "Nothing was changed", []int{1, 1}},
		{"add, settings", add, 2, false, "position 3 (read-only, from any, being configured, name of 8 characters), which cannot be used; to finish it, use " +
			`change_snmp_community with position 3, inactive, access "read-only", allow_from "192.0.2.7"; to remove it, use remove_snmp_community with position 3, inactive. Do not save`, []int{1, 1, 3}},
		{"add, turning on", add, 3, false, "position 3 (read-only, from 192.0.2.7, being configured", []int{1, 1, 3}},
		{"change, taking out", change, 1, false, "Nothing was changed", []int{1, 1}},
		{"change, settings", change, 2, false, "position 2 (read-only, from any, being configured", []int{1, 3}},
		{"change, turning on", change, 3, false, "which cannot be used", []int{1, 3}},
		{"remove", remove, 1, false, "Nothing was changed", []int{1, 1}},
		{"add, answer lost", add, 1, true, "", []int{1, 1, 1}},
		{"change, answer lost", change, 3, true, "", []int{1, 1}},
		{"remove, answer lost", remove, 1, true, "", []int{1}},
	} {
		// An error, and a switch that says yes and does nothing.
		for _, silent := range []bool{false, true} {
			if silent && tc.sent {
				continue
			}
			f := newAccessFake(t, "m4300-16x", ro)
			f.client.before = func(n int) (bool, error) {
				switch {
				case n != tc.fails:
					return true, nil
				case silent:
					return false, nil
				}
				return tc.sent, refused
			}
			_, err := tc.do(f.writer)
			var statuses []int
			for _, c := range f.list() {
				statuses = append(statuses, c.Status)
			}
			if !slices.Equal(statuses, tc.statuses) {
				t.Errorf("%s: statuses %v, want %v", tc.name, statuses, tc.statuses)
			}
			var verify *model.WriteVerificationError
			switch {
			case tc.sent && err != nil:
				t.Errorf("%s: %v, want success since the list shows the change", tc.name, err)
			case tc.sent:
			case err == nil || !strings.Contains(err.Error(), tc.says) || errors.Is(err, refused) == silent || errors.As(err, &verify) != silent:
				t.Errorf("%s, silent %v: %v", tc.name, silent, err)
			}
			namesHidden(t, "the error", err)
		}
	}
}

// What a failed command left behind can be finished or removed.
func TestLeftoverCommunityCanBeFinishedOrRemoved(t *testing.T) {
	ctx := context.Background()
	left := testCommunity(2, "test-ro", "0.0.0.0", "0.0.0.0", 1, 3)
	f := newAccessFake(t, "gsm7228ps", left)
	ref := model.SNMPCommunityRef{Position: model.Ptr(2), Inactive: true}
	got, err := f.writer.ChangeSNMPCommunity(ctx, ref, model.SNMPCommunitySettings{}, false)
	if err != nil || !got.After.Active() || f.client.sets != 1 {
		t.Errorf("finish: %v, %v", got, err)
	}
	f.change(func(st *State) { st.SNMPCommunities[1] = left })
	if _, err := f.writer.RemoveSNMPCommunity(ctx, ref, false); err != nil || len(f.list()) != 1 {
		t.Errorf("remove: %v", err)
	}
}

// movingTable changes the switch between the list and the second look.
type movingTable struct {
	*spoiler
	move func()
}

func (m *movingTable) Get(ctx context.Context, oids []string) ([]snmp.Row, error) {
	m.move()
	return m.spoiler.Get(ctx, oids)
}

func TestSNMPCommunityThatMoves(t *testing.T) {
	ctx := context.Background()
	for name, move := range map[string]func(st *State){
		"gone":         func(st *State) { st.SNMPCommunities = st.SNMPCommunities[:1] },
		"another name": func(st *State) { st.SNMPCommunities[1].Name = "test-r2" },
		"more access":  func(st *State) { st.SNMPCommunities[1].Access = 2 },
	} {
		f := newAccessFake(t, "gsm7252ps", openTest(2, "test-ro", 1))
		w, err := snmp.NewWriter(&movingTable{f.client, func() { f.change(move) }}, f.modelInfo)
		if err != nil {
			t.Fatal(err)
		}
		_, removeErr := w.RemoveSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(2)}, true)
		if !errors.Is(removeErr, model.ErrSNMP) || !strings.Contains(removeErr.Error(), "nothing was sent") || f.client.sets != 0 {
			t.Errorf("%s: %v", name, removeErr)
		}
		namesHidden(t, "the error", removeErr)
	}
}

// Giving up after the first request does not leave half a change.
func TestCancelledCommunityChangeIsFinished(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := newAccessFake(t, "gsm7252ps", openTest(2, "test-ro", 1))
	f.client.before = func(int) (bool, error) { cancel(); return true, nil }
	got, err := f.writer.ChangeSNMPCommunity(ctx, model.SNMPCommunityRef{Position: model.Ptr(2)}, model.SNMPCommunitySettings{AllowFrom: "192.0.2.7"}, false)
	if err != nil || !got.After.Active() || got.After.AllowFrom != "192.0.2.7" {
		t.Errorf("%v, %v", got, err)
	}
	if _, err := f.writer.AddSNMPCommunity(ctx, model.NewSNMPCommunityName("test-new"), model.SNMPCommunitySettings{Access: model.SNMPReadOnly, AllowFrom: "any"}, false); err == nil || len(f.list()) != 2 {
		t.Errorf("cancelled before the start: %v", err)
	}
}

// The fake obeys its own table: who may ask, from where, and who may write.
func TestSnmpFaceObeysItsCommunities(t *testing.T) {
	ctx := context.Background()
	f := newAccessFake(t, "gsm7252ps",
		openTest(2, "test-ro", 1), testCommunity(3, "test-r3", "127.0.0.0", "255.0.0.0", 2, 1), testCommunity(4, "test-r4", "192.0.2.0", "255.255.255.0", 2, 1),
		testCommunity(5, "test-r5", "0.0.0.0", "0.0.0.0", 2, 2), testCommunity(6, "test-r6", "0.0.0.0", "0.0.0.0", 2, 3))
	for name, want := range map[string]string{"test-ro": "read", "test-r3": "write", "test-r4": "", "test-r5": "", "test-r6": "", "test-none": ""} {
		client := f.dial(name)
		_, readErr := client.Get(ctx, []string{snmp.SysName})
		writeErr := client.Set(ctx, snmp.SetVarbind{OID: snmp.SysName, Value: "test", TypeLetter: "s"})
		if (readErr == nil) != (want != "") || (writeErr == nil) != (want == "write") {
			t.Errorf("%s: read %v, write %v, want %q", name, readErr, writeErr, want)
		}
		if want == "read" && !strings.Contains(writeErr.Error(), "NoAccess") {
			t.Errorf("a read-only write: %v", writeErr)
		}
	}
	// The cells of a community in use are fixed, and a seventh does not fit.
	f.State.LockState()
	v := f.State.communityOids()
	f.State.UnlockState()
	for _, vb := range []snmp.SetVarbind{
		{OID: v.CommunityTable + ".1.5.2", Value: 2, TypeLetter: "i"},
		{OID: v.CommunityTable + ".1.6.9", Value: 1, TypeLetter: "i"},
		{OID: v.CommunityTable + ".1.6.2", Value: 9, TypeLetter: "i"},
		{OID: v.CommunityCreate, Value: "test-new", TypeLetter: "s"},
		{OID: v.CommunityCreate, Value: strings.Repeat("t", 17), TypeLetter: "s"},
	} {
		if err := f.client.Set(ctx, vb); err == nil {
			t.Errorf("SET %s was accepted", vb.OID)
		}
	}
	if err := f.client.Set(ctx, snmp.SetVarbind{OID: v.CommunityCreate, Value: "test-ro", TypeLetter: "s"}); err != nil || len(f.list()) != 6 {
		t.Errorf("a name that is there: %v", err)
	}
	namesHidden(t, "the fake's own text", f.list())
}

// A test can put a seed without communities in place of the State while a switch runs.
func TestSnmpFaceAnswersAfterASeedWithoutCommunities(t *testing.T) {
	f := newAccessFake(t, "gsm7252ps")
	f.State.LockState()
	f.State.Restore(BuildState("gsm7252ps"))
	f.State.UnlockState()
	reader, err := snmp.NewReader(f.dial("test-rw"), f.modelInfo)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.GetSNMPAccess(context.Background())
	if err != nil || len(got.Communities) != 1 || got.Communities[0].Name.Reveal() != "test-rw" {
		t.Errorf("%v, %v, want the community of the switch", got, err)
	}
}

// On the command line the fake has the rules of the manuals, and the same list.
func TestCommunityCommandsOfTheFake(t *testing.T) {
	ctx := context.Background()
	for _, key := range cliModels {
		sw, err := NewVirtualSwitch(key, WithCommunity("test-rw"))
		if err != nil {
			t.Fatal(err)
		}
		face := NewCliFace(sw.State, fastpath.CLISpecs[key])
		run := func(command string) string {
			t.Helper()
			out, err := face.Run(ctx, command)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		if out := run("snmp-server community test-new"); out == cliAccepted {
			t.Errorf("%s: outside configuration mode: %q", key, out)
		}
		run("configure")
		if key == "gsm7228ps" { // no manual
			if out := run("snmp-server community test-new"); out == cliAccepted || len(sw.State.SNMPCommunities) != 1 {
				t.Errorf("%s: %q", key, out)
			}
			continue
		}
		for _, command := range []string{"snmp-server community test-new", "snmp-server community test-new", "snmp-server community ipaddr 192.0.2.0 test-new",
			"snmp-server community ipmask 255.255.255.0 test-new", "snmp-server community rw test-new", "no snmp-server community mode test-new"} {
			if out := run(command); out != cliAccepted {
				t.Errorf("%s: %s: %q", key, command, out)
			}
		}
		if want := (SNMPCommunitySim{Index: 2, Name: "test-new", Address: "192.0.2.0", Mask: "255.255.255.0", Access: communityReadWrite, Status: communityNotInService}); len(sw.State.SNMPCommunities) != 2 || sw.State.SNMPCommunities[1] != want {
			t.Errorf("%s: %v", key, sw.State.SNMPCommunities)
		}
		for _, command := range []string{"snmp-server community ro", "snmp-server community test-01234567890123", "snmp-server community ro test-other", "no snmp-server community test-other",
			"no snmp-server community rw test-new", "snmp-server community ipaddr any test-new", "snmp-server community test-new rw ipaddress 192.0.2.0"} {
			if out := run(command); out == cliAccepted {
				t.Errorf("%s: %s: %q", key, command, out)
			}
		}
		for i := range 5 {
			if out := run(fmt.Sprint("snmp-server community test-", i)); (out == cliAccepted) != (i < 4) {
				t.Errorf("%s: number %d: %q", key, i+3, out)
			}
		}
		if out := run("no snmp-server community test-new"); out != cliAccepted || len(sw.State.SNMPCommunities) != 5 {
			t.Errorf("%s: %q, %v", key, out, sw.State.SNMPCommunities)
		}
	}
}
