package virtual

// snmpface.go ports src/netgear_switch/virtual/faces/snmp.py's
// VirtualSnmpFace (the normative source; that repo is read-only from here --
// pin b26eb1f). Any discrepancy between this file and the Python source is
// a bug here. See D-VIRT §3/§7 for the full porting dossier this mirrors.
//
// SnmpFace is a real SNMPv2c command-responder agent serving a MibView,
// bound to an ephemeral UDP port on 127.0.0.1. Unlike the Python reference
// (which wraps pysnmp's asyncio dispatcher), this is a direct wire-codec
// implementation on top of gosnmp's exported encode/decode primitives
// (GoSNMP.SnmpDecodePacket / SnmpPacket.MarshalMsg) -- the resolved decision
// gate per D-VIRT §7: GoSNMPServer was rejected because it answers PDU-level
// noSuchName errors for absent OIDs, and per-varbind exception VALUES
// (NoSuchObject/NoSuchInstance/EndOfMibView embedded in the response, never
// a whole-PDU error status) are non-negotiable for hardware fidelity here.
//
// THE central fidelity point, mirrored exactly from the Python reference:
// every GET/GETNEXT/GETBULK varbind is always answered, with an
// is_implemented gate checked BEFORE the view's flat bisect for each
// varbind's own requested OID -- never a PDU-level error for an absent
// value. A SET PDU is the opposite: whole-PDU atomic (snapshot before any
// varbind applies; restore and answer a PDU-level error status if any
// varbind is rejected).

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/gosnmp/gosnmp"
)

// SnmpFace is a UDP SNMP v2c agent serving a MibView. A packet with another
// version, that cannot be decoded, or whose community State.SNMPCommunities does not
// allow for the client's address, gets no answer. A SET with a read-only community
// gets noAccess, which is assumed.
//
// GET and its variants answer every variable, with noSuchObject, noSuchInstance
// or endOfMibView for one that is absent. A SET applies all its variables or
// none, and a refusal is an SNMP error status. An answer shows every change
// made before the request, over any protocol.
type SnmpFace struct {
	view      *MibView
	community string // for a State without a list of communities
	host      string
	port      int // 0 (the default) asks the OS for an ephemeral port; see SetPort.

	mu   sync.Mutex
	conn *net.UDPConn
	stop context.CancelFunc
	wg   sync.WaitGroup

	faultBoot *boot // of the last request with a Fault; only serve uses it
}

// NewSnmpFace returns an SnmpFace serving view on host, normally "127.0.0.1".
// If the State has no list of communities (nil), it gets community, for reads and
// writes. Nothing listens until Start.
func NewSnmpFace(view *MibView, community, host string) *SnmpFace {
	f := &SnmpFace{view: view, community: community, host: host}
	view.LockState()
	defer view.UnlockState()
	f.ensureCommunities()
	return f
}

// ensureCommunities gives a State without a list of communities the one of the face. A
// test can put such a State in place while the switch runs. Hold the lock.
func (f *SnmpFace) ensureCommunities() {
	if st := f.view.state; st.SNMPCommunities == nil {
		st.SNMPCommunities = openCommunity(f.community)
		st.generation++
	}
}

// SetPort sets the UDP port the next Start listens on. The default, 0, lets the
// operating system choose.
func (f *SnmpFace) SetPort(port int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.port = port
}

// Start begins listening and returns the port. Calling it again without a Stop
// is an error.
func (f *SnmpFace) Start() (port int, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conn != nil {
		return 0, fmt.Errorf("virtual: SnmpFace.Start: already started")
	}

	// Resolve f.host rather than parse it: ParseIP gives nil for a name such as
	// "localhost", and ListenUDP takes nil to mean every interface.
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(f.host, strconv.Itoa(f.port)))
	if err != nil {
		return 0, fmt.Errorf("virtual: SnmpFace.Start: listen udp on %s: %w", f.host, err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return 0, fmt.Errorf("virtual: SnmpFace.Start: listen udp on %s: %w", f.host, err)
	}
	f.conn = conn
	ctx, stop := context.WithCancel(context.Background())
	f.stop = stop

	f.wg.Add(1)
	go f.serve(ctx, conn)

	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		// Unreachable: net.ListenUDP("udp", ...) always returns a *net.UDPAddr
		// from LocalAddr().
		return 0, fmt.Errorf("virtual: SnmpFace.Start: unexpected local addr type %T", conn.LocalAddr())
	}
	return udpAddr.Port, nil
}

// Stop closes the socket and waits for the serving goroutine. It does nothing
// if the face is not running.
func (f *SnmpFace) Stop() error {
	f.mu.Lock()
	conn, stop := f.conn, f.stop
	f.conn = nil
	f.mu.Unlock()

	if conn == nil {
		return nil
	}
	stop()
	err := conn.Close()
	f.wg.Wait()
	if err != nil {
		return fmt.Errorf("virtual: SnmpFace.Stop: %w", err)
	}
	return nil
}

// serve is the receive loop: decode each incoming datagram with gosnmp's own
// wire codec, dispatch, and reply in kind. A malformed packet, a non-v2c
// version, or a community mismatch is silently dropped -- no response at
// all, matching a real agent's VACM reject behaviour (D-VIRT §3.6) and the
// mock's deliberately v2c-only scope. Exits when conn is closed (Stop, or
// any other read error).
func (f *SnmpFace) serve(ctx context.Context, conn *net.UDPConn) {
	defer f.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return // socket closed (Stop): stop serving
		}

		decoder := &gosnmp.GoSNMP{}
		reqPkt, err := decoder.SnmpDecodePacket(buf[:n])
		if err != nil {
			continue // malformed packet: drop
		}
		if reqPkt.Version != gosnmp.Version2c {
			continue // v1/v3: drop (this mock is v2c-only)
		}
		resp, fault := f.handle(reqPkt, raddr.AddrPort().Addr())
		if resp == nil {
			continue // wrong community or unsupported PDU type: drop
		}
		out, err := resp.MarshalMsg()
		if err != nil {
			continue
		}
		if fault != (Fault{}) {
			if !fault.wait(ctx) {
				return
			}
			if f.view.state.bootNow() != f.faultBoot { // a restart loses it
				continue
			}
		}
		if out = fault.packet(out); out != nil {
			_, _ = conn.WriteToUDP(out, raddr)
		}
	}
}

// handle dispatches one decoded request packet to the matching PDU handler
// and builds the response envelope (same RequestID, community echoed).
// Returns nil for any PDU type this mock doesn't serve (traps, informs,
// v3 reports -- unreachable here since serve() already filtered to v2c) so
// the caller drops it.
//
// Holds the view's State lock for the WHOLE dispatch, GET/GETNEXT/GETBULK
// included, not just handleSet's write path (Go-only; see State.mu's doc
// comment): this is the single outermost boundary every SNMP request goes
// through on serve()'s background goroutine, and the SAME *State can be
// live-mutated concurrently by every OTHER bound face's own goroutine
// (NsdpFace, HTTPFace, CliFace via SSHFace/TelnetFace) -- a real switch only
// ever does one internal config/read operation at a time regardless of how
// many protocol listeners are bound, and this lock is what makes the mock
// behave the same way. handleGet/handleGetNext/handleGetBulk/handleSet
// themselves must NEVER lock again (this mutex is not reentrant); this is
// their one and only caller.
func (f *SnmpFace) handle(req *gosnmp.SnmpPacket, from netip.Addr) (*gosnmp.SnmpPacket, Fault) {
	if req.PDUType == gosnmp.SetRequest {
		f.view.LockState()
	} else {
		f.view.state.lockForSNMPRead()
	}
	defer f.view.UnlockState()
	if f.view.state.down() {
		return nil, Fault{}
	}

	f.ensureCommunities()
	read, write := f.view.state.communityAllows(req.Community, from)
	if !read {
		return nil, Fault{}
	}
	resp := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: req.Community,
		PDUType:   gosnmp.GetResponse,
		RequestID: req.RequestID,
	}
	fault := f.view.state.faultFor(func() Request { return snmpRequest(req) })
	if fault != (Fault{}) {
		f.faultBoot = f.view.state.currentBoot()
	}
	if fault.Kind == Refuse {
		resp.Variables, resp.Error, resp.ErrorIndex = echoRequest(req.Variables), gosnmp.SNMPError(cmp.Or(fault.Code, int(gosnmp.GenErr))), 1 //nolint:gosec // a test's own number
		return resp, fault
	}
	if !fault.acts() {
		return resp, fault
	}
	if f.view.state.nothingKnown() {
		resp.Variables, resp.Error, resp.ErrorIndex = echoRequest(req.Variables), gosnmp.GenErr, 1
		return resp, fault
	}
	switch req.PDUType {
	case gosnmp.GetRequest:
		resp.Variables = f.handleGet(req.Variables)
	case gosnmp.GetNextRequest:
		resp.Variables = f.handleGetNext(req.Variables)
	case gosnmp.GetBulkRequest:
		resp.Variables = f.handleGetBulk(req)
	case gosnmp.SetRequest:
		if !write {
			resp.Variables, resp.Error, resp.ErrorIndex = echoRequest(req.Variables), gosnmp.NoAccess, 1
			break
		}
		vars, errStatus, errIdx := f.handleSet(req.Variables)
		resp.Variables = vars
		resp.Error = errStatus
		resp.ErrorIndex = errIdx
	default:
		return nil, Fault{}
	}
	return resp, fault
}

// handleGet answers a GET: exact-match lookup per requested OID. Every
// requested varbind is always answered -- an unimplemented subtree yields a
// NoSuchObject varbind, an implemented-but-absent instance yields
// NoSuchInstance, and neither is ever a PDU-level error.
func (f *SnmpFace) handleGet(vars []gosnmp.SnmpPDU) []gosnmp.SnmpPDU {
	out := make([]gosnmp.SnmpPDU, len(vars))
	for i, vb := range vars {
		out[i] = f.getPDU(vb.Name)
	}
	return out
}

// getPDU answers one GET varbind: the is_implemented gate is checked BEFORE
// the view's bisect (D-VIRT §2.9's three-way rule), so a request that
// targets a whole unregistered subtree root answers NoSuchObject rather
// than whatever unrelated (but implemented) OID the bisect would otherwise
// find next.
func (f *SnmpFace) getPDU(name string) gosnmp.SnmpPDU {
	oid, ok := oidToInts(name)
	if !ok {
		return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchObject}
	}
	if !f.view.IsImplemented(oid) {
		return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchObject}
	}
	entry, ok := f.view.Get(oid)
	if !ok {
		return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchInstance}
	}
	val, typ := toWireValue(entry.Type, entry.Value)
	return gosnmp.SnmpPDU{Name: name, Type: typ, Value: val}
}

// handleGetNext answers a plain GETNEXT: one chained next-step per
// requested varbind.
func (f *SnmpFace) handleGetNext(vars []gosnmp.SnmpPDU) []gosnmp.SnmpPDU {
	out := make([]gosnmp.SnmpPDU, len(vars))
	for i, vb := range vars {
		out[i] = f.getNextPDU(vb.Name)
	}
	return out
}

// getNextPDU answers one GETNEXT step from name: the is_implemented gate
// applies to name itself (the REQUESTED oid for this step -- see D-VIRT
// §7's chaining note: a GETBULK repetition's "requested" oid for step N+1
// is the OID returned by step N, so re-checking here is exactly the
// per-step gate the dossier calls for, not a redundant recheck). Past the
// end of the view answers EndOfMibView, never a PDU-level error.
func (f *SnmpFace) getNextPDU(name string) gosnmp.SnmpPDU {
	oid, ok := oidToInts(name)
	if !ok {
		return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchObject}
	}
	if !f.view.IsImplemented(oid) {
		return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchObject}
	}
	entry, ok := f.view.GetNext(oid)
	if !ok {
		return gosnmp.SnmpPDU{Name: name, Type: gosnmp.EndOfMibView}
	}
	val, typ := toWireValue(entry.Type, entry.Value)
	return gosnmp.SnmpPDU{Name: "." + intsToOID(entry.OID), Type: typ, Value: val}
}

// handleGetBulk answers a GETBULK PDU: the first NonRepeaters varbinds each
// get one GetNext-style step (like handleGetNext); the remaining varbinds
// are each stepped MaxRepetitions times, chaining each step's result OID
// into the next step's request -- laid out row-major (repetition 0 for
// every repeated varbind, then repetition 1, ...), matching RFC 3416.
// Once a repeated varbind's chain reaches EndOfMibView or NoSuchObject, every
// further repetition for that column is filled with EndOfMibView rather
// than re-querying (a real agent's walk terminator, once reached, stays
// reached).
func (f *SnmpFace) handleGetBulk(req *gosnmp.SnmpPacket) []gosnmp.SnmpPDU {
	vars := req.Variables
	nonRepeaters := int(req.NonRepeaters)
	if nonRepeaters > len(vars) {
		nonRepeaters = len(vars)
	}
	maxReps := int(req.MaxRepetitions)

	out := make([]gosnmp.SnmpPDU, 0, len(vars))
	for i := 0; i < nonRepeaters; i++ {
		out = append(out, f.getNextPDU(vars[i].Name))
	}

	repeated := vars[nonRepeaters:]
	if len(repeated) == 0 || maxReps <= 0 {
		return out
	}

	current := make([]string, len(repeated))
	done := make([]bool, len(repeated))
	for i, vb := range repeated {
		current[i] = vb.Name
	}
	for r := 0; r < maxReps; r++ {
		for i := range repeated {
			if done[i] {
				out = append(out, gosnmp.SnmpPDU{Name: current[i], Type: gosnmp.EndOfMibView})
				continue
			}
			pdu := f.getNextPDU(current[i])
			out = append(out, pdu)
			if pdu.Type == gosnmp.EndOfMibView || pdu.Type == gosnmp.NoSuchObject {
				done[i] = true
			} else {
				current[i] = pdu.Name
			}
		}
	}
	return out
}

// handleSet answers a SET PDU atomically (D-VIRT §3.5): snapshot the
// underlying state; for each varbind in order, reject an unrecognized OID
// with notWritable (wire error-index = idx+1) or a failed apply with
// wrongValue; on ANY failure, restore the snapshot and return a PDU-level
// error status echoing the ORIGINAL request varbinds (never the
// partially-applied out slice); on full success, echo the applied varbinds
// back.
//
// Does NOT lock State itself -- its one caller, handle(), already holds
// State's lock for the whole dispatch (see handle's own doc comment); this
// mutex is not reentrant, so locking again here would deadlock every SET.
func (f *SnmpFace) handleSet(vars []gosnmp.SnmpPDU) (out []gosnmp.SnmpPDU, errStatus gosnmp.SNMPError, errIndex uint8) {
	snapshot := f.view.SnapshotState()
	applied := make([]gosnmp.SnmpPDU, len(vars))
	for i, vb := range vars {
		oid := strings.TrimLeft(vb.Name, ".")
		if !f.view.IsWritableOID(oid) {
			f.view.RestoreState(snapshot)
			return echoRequest(vars), gosnmp.NotWritable, uint8(i + 1) //nolint:gosec // a SET PDU carries at most a handful of varbinds, never close to 255
		}
		status, ok := applyUncommitted(f.view, oid, fromWireValue(vb))
		if !ok {
			f.view.RestoreState(snapshot)
			return echoRequest(vars), status, uint8(i + 1) //nolint:gosec // see above
		}
		applied[i] = vb
	}
	return applied, gosnmp.NoError, 0
}

// echoRequest copies vars, for a SET error response: the PDU-level error
// path must echo back exactly what the client sent, never the (possibly
// partially built) success-path output slice.
func echoRequest(vars []gosnmp.SnmpPDU) []gosnmp.SnmpPDU {
	return append([]gosnmp.SnmpPDU(nil), vars...)
}

// applyUncommitted calls view.ApplyWrite(oid, value), reporting
// ok=false instead of letting a panic escape: State.ApplyWrite's int/byte
// coercion helpers (mustInt/asBytes) panic on a value of a shape no real
// call site should ever pass (D-VIRT §1.7) -- for this face, an
// attacker-or-bug-controlled SET value reaching that helper is exactly the
// "apply-uncommitted failure" the dossier maps to a clean wrongValue error
// status, never a crashed/dropped response.
//
// Three panic classes are distinguished from the generic case, mirroring
// Python faces/snmp.py's write_variables three-way
// except CommitFailedError/NotWritableError/InconsistentValueError dispatch
// (snmp.py:307-317) exactly: State.ApplyWrite (and its state_switchport.go
// helpers) wrap one of state.go's three sentinel errors
// (errCommitFailed/errNotWritable/errInconsistentValue) into every such
// panic's dynamic message, and errors.Is below recovers the classification
// from that wrap regardless of the specific message text -- mirroring a
// real agent's own SMI error-status for each measured refusal (commitFailed
// for the read-only Q-BRIDGE PortList / switchport native-VLAN range check;
// notWritable for the switchport tagged/untagged participation columns;
// inconsistentValue for a VLAN-row creation this model's SNMP agent
// refuses, e.g. the syslog-host RowStatus SET at an absent index or the
// GS728TPP VLAN-creation refusal). Any OTHER panic (a malformed SET value
// reaching mustInt/asBytes, or a bug) is the generic wrongValue every other
// rejected SET in this mock answers with.
func applyUncommitted(v *MibView, oid string, value any) (status gosnmp.SNMPError, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			ok = false
			err, isErr := r.(error)
			switch {
			case isErr && errors.Is(err, errCommitFailed):
				status = gosnmp.CommitFailed
			case isErr && errors.Is(err, errNotWritable):
				status = gosnmp.NotWritable
			case isErr && errors.Is(err, errInconsistentValue):
				status = gosnmp.InconsistentValue
			default:
				status = gosnmp.WrongValue
			}
		}
	}()
	v.ApplyWrite(oid, value)
	return gosnmp.NoError, true
}

// toWireValue converts one ViewEntry's (type, value) pair to the gosnmp
// wire value/type gosnmp's own marshaller expects for that Asn1BER tag (see
// marshal.go's marshalVarbind type switch) -- D-VIRT §3.2's SMI value
// mapping. Go's OCTETSTR/IPADDR/OID values are already raw bytes/strings
// (no latin-1 encode step needed, unlike the Python reference).
func toWireValue(snmpType, value string) (any, gosnmp.Asn1BER) {
	switch snmpType {
	case "INTEGER":
		n, err := strconv.Atoi(value)
		if err != nil {
			panic(fmt.Sprintf("virtual: toWireValue: INTEGER value %q not an int", value))
		}
		return n, gosnmp.Integer
	case "Gauge32":
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			panic(fmt.Sprintf("virtual: toWireValue: Gauge32 value %q not a uint32", value))
		}
		return uint32(n), gosnmp.Gauge32 //nolint:gosec // bounds-checked by ParseUint(..., 32)
	case "Counter32":
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			panic(fmt.Sprintf("virtual: toWireValue: Counter32 value %q not a uint32", value))
		}
		return uint32(n), gosnmp.Counter32 //nolint:gosec // bounds-checked by ParseUint(..., 32)
	case "Counter64":
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			panic(fmt.Sprintf("virtual: toWireValue: Counter64 value %q not a uint64", value))
		}
		return n, gosnmp.Counter64
	case "TimeTicks":
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			panic(fmt.Sprintf("virtual: toWireValue: TimeTicks value %q not a uint32", value))
		}
		return uint32(n), gosnmp.TimeTicks //nolint:gosec // bounds-checked by ParseUint(..., 32)
	case "OCTETSTR":
		return []byte(value), gosnmp.OctetString
	case "IPADDR":
		return value, gosnmp.IPAddress
	case "OID":
		return value, gosnmp.ObjectIdentifier
	default:
		panic(fmt.Sprintf("virtual: toWireValue: unsupported snmp type token %q", snmpType))
	}
}

// fromWireValue converts an incoming SET varbind's decoded gosnmp value to
// a plain Go value for State.ApplyWrite, mirroring the Python reference's
// _from_smi_value: any integer-family wire type widens to int; OctetString
// passes through as []byte; IPAddress and anything else render as their
// wire-decoded string form (gosnmp already decodes IPAddress to a dotted
// string -- see gosnmp.go's normalizeVarbind in package snmp).
func fromWireValue(vb gosnmp.SnmpPDU) any {
	switch v := vb.Value.(type) {
	case int:
		return v
	case int8:
		return int(v)
	case int16:
		return int(v)
	case int32:
		return int(v)
	case int64:
		return int(v)
	case uint:
		return int(v)
	case uint8:
		return int(v)
	case uint16:
		return int(v)
	case uint32:
		return int(v)
	case uint64:
		return int(v) //nolint:gosec // SET values are switch config knobs (VLAN IDs, PVIDs, ...), never near 2^63
	case []byte:
		return v
	case string:
		return v
	default:
		return fmt.Sprint(v)
	}
}
