package virtual

// mibview.go ports src/netgear_switch/virtual/faces/mibview.py's StateMibView
// (the normative source; that repo is read-only from here -- pin b26eb1f).
// Any discrepancy between this file and the Python source is a bug here.
// See D-VIRT §2 for the full porting dossier this mirrors.
//
// MibView is a pure OID responder over State.OIDMap(): no network, no
// pysnmp/gosnmp dependency here at all (that lives in snmpface.go) -- just a
// numerically sorted (oid []int, type, value) list answering exact-match GET
// and GETNEXT with binary search. Task 15's equivalent later wires this into
// the real gosnmp-codec agent face (snmpface.go, this same package).

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// ViewEntry is one row of a MibView.
type ViewEntry struct {
	// OID is the numeric object identifier, one element per arc.
	OID []int
	// Type is the SNMP type token, as in OIDEntry.SnmpType.
	Type string
	// Value is the value, as in OIDEntry.Value.
	Value string
}

// MibView is what a State serves over SNMP, sorted by OID. Construct it with
// NewMibView.
//
// It takes the State's rows again at the first Get or GetNext after each
// LockState, ApplyWrite or Restore. So a change made under the lock, over any
// protocol, shows once the lock is taken again. If one holder of the lock reads,
// changes a field of the State directly and reads again, the second read is
// still the old one: call LockState anew before it.
//
// A MibView takes no lock itself. When other goroutines use the State, hold
// LockState around each call.
type MibView struct {
	state   *State
	entries []ViewEntry
	// built is the State.generation that entries shows.
	built uint64
	// saveStatus is the OID of the one value that changes with time rather than
	// with a write (see SaveConfigSim), or nil.
	saveStatus []int
}

// NewMibView returns a MibView of state.
func NewMibView(state *State) *MibView {
	v := &MibView{state: state}
	if save := state.saveOids(); save != nil {
		v.saveStatus, _ = oidToInts(save.Status)
	}
	v.rebuild()
	return v
}

// oidToInts parses a dotted-decimal OID string (with or without a leading
// dot) into its component ints. Returns ok=false for anything that isn't
// purely numeric dotted components -- never panics on its own, since
// snmpface.go also feeds this untrusted wire input; rebuild below is the
// one caller that treats a false ok as an internal-data bug (State.OIDMap()
// is trusted to only ever produce canonical numeric OID strings).
func oidToInts(oid string) ([]int, bool) {
	oid = strings.TrimPrefix(oid, ".")
	if oid == "" {
		return nil, false
	}
	parts := strings.Split(oid, ".")
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

// intsToOID renders oid's components back to a dotted-decimal string (no
// leading dot), the inverse of oidToInts.
func intsToOID(oid []int) string {
	parts := make([]string, len(oid))
	for i, n := range oid {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ".")
}

// rebuild sorts the State's rows again. They are in numeric OID order, so ".8.2"
// comes before ".8.10". search calls it when State.generation has moved: doing
// it for every request would be simpler, but takes about 6 ms on the largest
// model, and a walk makes over a hundred requests.
func (v *MibView) rebuild() {
	m := v.state.OIDMap()
	entries := make([]ViewEntry, 0, len(m))
	for oid, e := range m {
		ints, ok := oidToInts(oid)
		if !ok {
			panic(fmt.Sprintf("virtual: MibView: State.OIDMap produced non-numeric OID %q", oid))
		}
		entries = append(entries, ViewEntry{OID: ints, Type: e.SnmpType, Value: e.Value})
	}
	slices.SortFunc(entries, func(a, b ViewEntry) int { return slices.Compare(a.OID, b.OID) })
	v.entries = entries
	v.built = v.state.generation
}

// search returns the index of the leftmost entry whose OID is >= oid
// (bisect_left), and whether that entry's OID equals oid exactly. Since
// State.OIDMap() is a map keyed by a canonical OID string, entries can never
// contain a duplicate OID, so this single search doubles as both Get's
// bisect_left+eq check and (via the +1-on-match adjustment in GetNext)
// GetNext's bisect_right. Every read comes through here, so this is where the
// view catches up with the State.
func (v *MibView) search(oid []int) (int, bool) {
	if v.built != v.state.generation {
		v.rebuild()
	}
	return slices.BinarySearchFunc(v.entries, oid, func(e ViewEntry, target []int) int {
		return slices.Compare(e.OID, target)
	})
}

// Get returns the row at exactly oid, or nil and false when there is none. Call
// IsImplemented first to tell a missing row from a table the model does not
// have.
func (v *MibView) Get(oid []int) (entry *ViewEntry, ok bool) {
	i, found := v.search(oid)
	if !found {
		return nil, false
	}
	return v.at(i), true
}

// at returns entry i, with the save status read from the state now.
func (v *MibView) at(i int) *ViewEntry {
	e := &v.entries[i]
	if v.saveStatus != nil && slices.Equal(e.OID, v.saveStatus) {
		e.Value = v.state.saveStatusValue()
	}
	return e
}

// GetNext returns the first row after oid, never oid itself, or nil and false
// at the end of the view. Call IsImplemented first, as for Get.
func (v *MibView) GetNext(oid []int) (entry *ViewEntry, ok bool) {
	i, found := v.search(oid)
	if found {
		i++
	}
	if i >= len(v.entries) {
		return nil, false
	}
	return v.at(i), true
}

// ApplyWrite applies one write to the State. It panics where State.ApplyWrite
// does.
func (v *MibView) ApplyWrite(oid string, value any) {
	v.state.ApplyWrite(oid, value)
}

// SnapshotState returns a copy of the State to give to RestoreState if a group
// of writes fails.
func (v *MibView) SnapshotState() *State {
	return v.state.Snapshot()
}

// RestoreState puts the State back as it was at SnapshotState.
func (v *MibView) RestoreState(snapshot *State) {
	v.state.Restore(snapshot)
}

// IsWritableOID calls State.IsWritableOID.
func (v *MibView) IsWritableOID(oid string) bool {
	return v.state.IsWritableOID(oid)
}

// LockState locks the State. Hold it across a whole group of writes, from
// SnapshotState to the last one, so that no other goroutine sees half of it. See
// State.LockState.
func (v *MibView) LockState() { v.state.LockState() }

// UnlockState releases the lock taken by LockState.
func (v *MibView) UnlockState() { v.state.UnlockState() }

// IsImplemented reports whether the model's agent has the subtree oid is in.
// When it is false an agent answers noSuchObject, for example for the PoE table
// on a model without PoE.
func (v *MibView) IsImplemented(oid []int) bool {
	return v.state.IsOIDImplemented(intsToOID(oid))
}
