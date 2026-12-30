package virtual

import (
	"fmt"
	"slices"

	"github.com/mithro/go-netgear-switch-library/model"
)

// eventLogCapacity is how many rows the switch's own event table holds.
const eventLogCapacity = 256

// EventRowSim is one row of the switch's event table.
type EventRowSim struct {
	// TimeText is the event time as the switch words it.
	TimeText string
	// Message is the event text.
	Message string
}

// EventLogSim is the switch's own event log, served over SNMP by models with a
// vendor OID subtree. UpTimeTicks belongs to it because a switch with no clock
// set counts its event times from the start of that uptime, so the two only
// make sense together.
type EventLogSim struct {
	// Total is the number of events logged since the switch started, including
	// those no longer held.
	Total int
	// Unviewed is the number of events the switch counts as not yet viewed.
	Unviewed int
	// UpTimeTicks is sysUpTime, in hundredths of a second.
	UpTimeTicks int
	// Rows is the table in index order, which is not time order: the table is a
	// ring and wraps.
	Rows []EventRowSim
}

func (l *EventLogSim) clone() *EventLogSim {
	if l == nil {
		return nil
	}
	cp := *l
	cp.Rows = slices.Clone(l.Rows)
	return &cp
}

// append logs one more event the way the switch does: event number Total goes
// to row Total % 256, overwriting the oldest once the ring is full.
func (l *EventLogSim) append(timeText, message string) {
	row := l.Total % eventLogCapacity
	if row == len(l.Rows) {
		l.Rows = append(l.Rows, EventRowSim{timeText, message})
	} else {
		l.Rows[row] = EventRowSim{timeText, message}
	}
	l.Total++
	l.Unviewed++
}

// LogEvent logs one more event on the running switch, so the next SNMP request
// sees it. It is for tests of a read that overlaps the switch's own logging. It
// also refreshes everything else SNMP serves from State.
//
// The error wraps model.ErrUnsupportedCapability when the switch has not been
// started, does not speak SNMP, or has a nil State.EventLog. It takes the State
// lock.
func (v *VirtualSwitch) LogEvent(timeText, message string) error {
	v.mu.Lock()
	view := v.snmpView
	v.mu.Unlock()
	if view == nil {
		return fmt.Errorf("model %q serves no event log on a running SNMP face: %w",
			v.modelInfo.Key, model.ErrUnsupportedCapability)
	}
	view.LockState()
	defer view.UnlockState()
	if v.State.EventLog == nil {
		return fmt.Errorf("model %q serves no event log on a running SNMP face: %w",
			v.modelInfo.Key, model.ErrUnsupportedCapability)
	}
	v.State.EventLog.append(timeText, message)
	view.Rebuild()
	return nil
}
