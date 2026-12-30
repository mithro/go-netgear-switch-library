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
	TimeText string
	Message  string
}

// EventLogSim is the switch's own event log as the vendor <base>.1.1.2 subtree
// holds it, mirroring Python's EventLogSim. Rows is in table-index order, as
// the agent publishes it, not sorted by time.
//
// UpTimeTicks is the sysUpTime read in the same capture: a switch with no
// clock set counts its event times from that start, so the two values only
// make sense together.
type EventLogSim struct {
	Total       int
	Unviewed    int
	UpTimeTicks int
	Rows        []EventRowSim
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
// sees it. It is for tests of a read that overlaps a busy switch's own logging.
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
