package virtual

import (
	"fmt"
	"strconv"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// observedSaveTime is how long agentSaveConfigStatus read savingInProcess after
// a real SET on 2026-12-12, read about every 0.21 s.
var observedSaveTime = map[string]time.Duration{
	"gsm7252ps": 5800 * time.Millisecond,
	"gsm7228ps": 440 * time.Millisecond,
}

// SaveConfigSim is how the fake saves its configuration when asked over SNMP.
// Only gsm7252ps and gsm7228ps answer for it.
//
// By default a save goes as it did on both real switches: the status reads 3
// (complete) until InProcessDelay has passed, then 2 (in process) for
// InProcess, then 3 again. Only then does the running configuration count as
// saved. What a real switch does with its configuration was not observed.
//
// RunningGeneration goes up by one with every accepted SNMP write to anything
// else, and a completed save copies the value it had at the request to
// SavedGeneration. Writes over the other protocols are not counted.
type SaveConfigSim struct {
	// SaveValue is what agentSaveConfig reads: 2 (disable) on both switches.
	// That a SET does not change it is an assumption.
	SaveValue int
	// Status is the status while no save is in flight: 3 on both switches.
	Status model.SaveConfigStatus
	// StatusOnSave is what a save request leads to. SaveComplete is the
	// observed save. Any other value takes effect at once: a failed save, one
	// that never finishes, or a request the agent took and ignored.
	StatusOnSave model.SaveConfigStatus
	// Refuse answers the SET with commitFailed.
	Refuse bool
	// InProcessDelay is the time from the SET to the first 2.
	InProcessDelay time.Duration
	// InProcess is how long the status reads 2. Zero completes the save at the
	// SET.
	InProcess time.Duration
	// Clock replaces time.Now if it is not nil.
	Clock func() time.Time

	// RunningGeneration counts the changes made to the configuration over SNMP.
	RunningGeneration int
	// SavedGeneration is the RunningGeneration that was last saved.
	SavedGeneration int
	// Requests counts the accepted enable(1) requests.
	Requests int

	// RequestedAt is when the save in flight was requested, or the zero time.
	RequestedAt time.Time
	// PendingGeneration is the RunningGeneration that the save in flight will
	// store.
	PendingGeneration int
}

func newSaveConfigSim(modelKey string) SaveConfigSim {
	return SaveConfigSim{
		SaveValue:      2,
		Status:         model.SaveComplete,
		StatusOnSave:   model.SaveComplete,
		InProcessDelay: 130 * time.Millisecond,
		InProcess:      observedSaveTime[modelKey],
	}
}

func (c *SaveConfigSim) now() time.Time {
	if c.Clock != nil {
		return c.Clock()
	}
	return time.Now()
}

// start handles an accepted enable(1). If a save is still in flight it starts
// over, so the status reads its old value again for InProcessDelay. That is an
// assumption: nobody has sent a real switch a second request during a save.
func (c *SaveConfigSim) start() {
	c.Requests++
	c.PendingGeneration = c.RunningGeneration
	if c.StatusOnSave == model.SaveComplete && c.InProcess > 0 {
		c.RequestedAt = c.now()
		return
	}
	c.RequestedAt = time.Time{}
	c.Status = c.StatusOnSave
	if c.Status == model.SaveComplete {
		c.SavedGeneration = c.PendingGeneration
	}
}

// StatusNow returns the status a read sees now. It finishes a save whose time
// is up, so hold the State lock.
func (c *SaveConfigSim) StatusNow() model.SaveConfigStatus {
	if c.RequestedAt.IsZero() {
		return c.Status
	}
	elapsed := c.now().Sub(c.RequestedAt)
	if elapsed < c.InProcessDelay {
		return c.Status
	}
	if elapsed < c.InProcessDelay+c.InProcess {
		return model.SaveInProcess
	}
	c.RequestedAt = time.Time{}
	c.Status = model.SaveComplete
	c.SavedGeneration = c.PendingGeneration
	return c.Status
}

// Unsaved reports whether a change made over SNMP has not been saved.
func (c *SaveConfigSim) Unsaved() bool {
	c.StatusNow()
	return c.RunningGeneration != c.SavedGeneration
}

// saveOids returns the model's save OIDs, or nil if its agent has none.
func (s *State) saveOids() *snmp.SaveConfigOids {
	o, err := snmp.GetSaveConfigOids(s.mustModel())
	if err != nil {
		return nil
	}
	return &o
}

// applySaveRequest handles a SET of agentSaveConfig, enable(1) or disable(2).
func (s *State) applySaveRequest(value int) {
	switch {
	case value != 1 && value != 2:
		panic(fmt.Errorf("virtual: agentSaveConfig takes enable(1) or disable(2), got %d", value))
	case s.SaveConfig.Refuse:
		panic(fmt.Errorf("virtual: this agent refuses to save the configuration: %w", errCommitFailed))
	case value == 1:
		s.SaveConfig.start()
	}
}

func (s *State) saveStatusValue() string {
	return strconv.Itoa(int(s.SaveConfig.StatusNow()))
}
