package virtual

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/snmp"
)

// How the fake shows and changes the set speed and flow control over SNMP follows the
// text of NETGEAR's MIBs (agentPortConfigTable). No switch was ever seen doing it, so
// everything here is assumed: the types that a port has and accepts, the error for
// another one, and that the GSM7252PS has the flow control values of its MIB.

const mauTypeRoot = "1.3.6.1.2.1.26.4."

// The last numbers of the types that a new port has: 1000BASE-T and 10GBASE-X.
const (
	mau1000BaseT = 30
	mau10GBaseX  = 31
)

// mauOfMode has the type for each fixed speed, in the words of PortSim.PhysicalMode.
var mauOfMode = map[string]int{
	"10 Half": 10, "10 Full": 11, "100 Half": 15, "100 Full": 16, "1000 Full": mau1000BaseT,
	"2.5G Full": 103, "5G Full": 104, "10G Full": mau10GBaseX,
}

// portType is the last number of the port's agentPortDefaultType.
func (sim *PortSim) portType() int {
	if mau, fixed := mauOfMode[sim.physicalMode()]; fixed {
		return mau
	}
	if sim.KeptType != 0 {
		return sim.KeptType
	}
	return mau1000BaseT
}

// portTableOids returns the model's OIDs, or nil if its agent has no such table.
func (s *State) portTableOids() *snmp.VendorOids {
	if reason, _ := snmp.PortSettingsRefusal(s.mustModel()); reason != "" || s.NoPortTable {
		return nil
	}
	return resolveVendorOids(s.mustModel())
}

// flowOffCode is 3 in the MIB of the managed switches and 2 in that of the S3300.
func (s *State) flowOffCode() int {
	if s.ModelKey == "gsm7228ps" {
		return 2
	}
	return 3
}

func (s *State) addPortTableOIDs(out map[string]OIDEntry) {
	v := s.portTableOids()
	if v == nil {
		return
	}
	lags := map[int]bool{}
	for port, sim := range s.Ports {
		switch sim.IfType {
		case 161:
			lags[port] = true
		case 6:
			autoNeg, flow := 2, s.flowOffCode()
			if sim.physicalMode() == "Auto" {
				autoNeg = 1
			}
			if sim.FlowControl {
				flow = 1
			}
			out[colKey(v.PortDefaultType, port)] = entry("OID", mauTypeRoot+strconv.Itoa(sim.portType()))
			out[colKey(v.PortAutoNeg, port)] = entry("INTEGER", strconv.Itoa(autoNeg))
			out[colKey(v.PortFlowControl, port)] = entry("INTEGER", strconv.Itoa(flow))
		}
	}
	for lag, members := range s.LAGs {
		lags[lag] = true
		for _, port := range members {
			out[fmt.Sprintf("%s.%d.%d", v.LagMember, lag, port)] = entry("INTEGER", strconv.Itoa(port))
		}
	}
	for lag := range lags {
		out[colKey(v.LagIndex, lag)] = entry("INTEGER", strconv.Itoa(lag))
	}
}

// portTableCell returns the column that oid is in and its port, or nil.
func (s *State) portTableCell(oid string) (column string, sim *PortSim) {
	if v := s.portTableOids(); v != nil {
		for _, column := range []string{v.PortDefaultType, v.PortAutoNeg, v.PortFlowControl} {
			if port, ok := columnTail(column, oid); ok {
				if sim := s.Ports[port]; sim != nil && sim.IfType == 6 {
					return column, sim
				}
			}
		}
	}
	return "", nil
}

// applyPortTableWrite carries out a SET to the table, and reports whether oid was in it.
func (s *State) applyPortTableWrite(oid string, value any) bool {
	column, sim := s.portTableCell(oid)
	if sim == nil {
		return false
	}
	v := s.portTableOids()
	switch column {
	case v.PortDefaultType:
		mau, err := strconv.Atoi(strings.TrimPrefix(strings.TrimPrefix(asString(value), "."), mauTypeRoot))
		if err != nil || !s.takesType(sim, mau) {
			panic(fmt.Sprintf("virtual: the port does not take the type %v", value))
		}
		if sim.physicalMode() == "Auto" {
			sim.KeptType = mau
			return true
		}
		sim.fixAt(mau)
	case v.PortAutoNeg:
		switch mustInt(oid, value) {
		case 1:
			sim.KeptType = sim.portType()
			sim.setPhysicalMode("Auto")
		case 2:
			sim.fixAt(sim.portType())
		default:
			panic("virtual: auto-negotiation is 1 or 2")
		}
	case v.PortFlowControl:
		// The fake cannot keep "asymmetric".
		code := mustInt(oid, value)
		if code != 1 && code != s.flowOffCode() {
			panic("virtual: the port does not take this flow control")
		}
		sim.FlowControl = code == 1
	}
	return true
}

// takesType reports whether a port can be fixed at a type: a copper one at 10 and 100, but
// not at 10 on an M4300, and any port at what it has.
func (s *State) takesType(sim *PortSim, mau int) bool {
	if mau == sim.portType() {
		return true
	}
	if sim.portType() == mau10GBaseX {
		return false
	}
	return mau == 15 || mau == 16 || (mau == 10 || mau == 11) && !strings.HasPrefix(s.ModelKey, "m4300-")
}

// fixAt turns auto-negotiation off. Like the command line, the port does not do it at 1000.
func (sim *PortSim) fixAt(mau int) {
	for mode, number := range mauOfMode {
		if number == mau && mau != mau1000BaseT {
			sim.setPhysicalMode(mode)
			return
		}
	}
	panic(errInconsistentValue)
}

func cloneLAGs(lags map[int][]int) map[int][]int {
	out := maps.Clone(lags)
	for lag, members := range out {
		out[lag] = slices.Clone(members)
	}
	return out
}
