package virtual

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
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

// SaveConfigSim is how the fake saves its configuration when asked over SNMP, which only
// gsm7252ps and gsm7228ps answer, or by "write memory" on the command line, which saves at
// once.
//
// Over SNMP, by default a save goes as it did on both real switches: the status reads 3
// (complete) until InProcessDelay has passed, then 2 (in process) for
// InProcess, then 3 again. Only then does the running configuration count as
// saved. What a real switch does with its configuration was not observed.
//
// Whether anything is unsaved is a question for State.Unsaved, which counts
// changes over every protocol.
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
	// Refuse answers the SET with commitFailed. With Refuse, or with StatusOnSave set to
	// SaveFailed, "write memory" answers that it did not save, in the words that owners of
	// an M4100 reported.
	Refuse bool
	// Answer replaces what "write memory" answers once it has saved, "Configuration
	// Saved!", which is ASSUMED.
	Answer string
	// Question replaces the question that "write memory" asks, which is ASSUMED.
	Question string
	// Log is more text in "show logging buffered", before the lines about saves. Others
	// choose what is in a real log.
	Log string
	// Logs makes a save by a web login or "write memory" leave a line in "show logging
	// buffered". Set on gsm7228ps, where that was seen for web logins; that "write memory"
	// does the same is ASSUMED. What other models log is not known.
	Logs bool
	// InProcessDelay is the time from the SET to the first 2.
	InProcessDelay time.Duration
	// InProcess is how long the status reads 2. Zero completes the save at the
	// SET.
	InProcess time.Duration
	// Clock replaces time.Now if it is not nil.
	Clock func() time.Time

	// SavesAtOnce keeps every change over a restart, as if each had been saved. ASSUMED
	// for gs105pe, gs110emx and gs305ep, which have no known way to save. INFERRED for the
	// gs728tpp: its page for IPv6 was seen to write the startup configuration at once, and
	// its web UI has no way to save. The manual of the S3300 says that it saves changes by itself, which was never seen.
	SavesAtOnce bool

	// saved is the configuration that was last saved.
	saved savedConfig
	// logged counts the lines in the log.
	logged int
	// Requests counts the accepted enable(1) requests.
	Requests int

	// RequestedAt is when the save in flight was requested, or the zero time.
	RequestedAt time.Time
	// pending is what the save in flight will store.
	pending savedConfig
}

// savedConfig is one saved configuration. It is never changed, so copies may share it.
type savedConfig struct {
	text   string // as runningConfig gave it
	config *State // with nothing in it but the configuration
}

func newSaveConfigSim(modelKey string) SaveConfigSim {
	return SaveConfigSim{
		SaveValue:      2,
		Status:         model.SaveComplete,
		StatusOnSave:   model.SaveComplete,
		InProcessDelay: 130 * time.Millisecond,
		InProcess:      observedSaveTime[modelKey],
		Logs:           modelKey == "gsm7228ps",
		SavesAtOnce:    modelKey == "gs105pe" || modelKey == "gs110emx" || modelKey == "gs305ep" || modelKey == "gs728tpp",
	}
}

func (c *SaveConfigSim) now() time.Time {
	if c.Clock != nil {
		return c.Clock()
	}
	return time.Now()
}

// start handles an accepted enable(1) that is to save running. If a save is
// still in flight it starts over, so the status reads its old value again for
// InProcessDelay. That is an assumption: nobody has sent a real switch a second
// request during a save.
func (c *SaveConfigSim) start(running savedConfig) {
	c.Requests++
	c.pending = running
	if c.StatusOnSave == model.SaveComplete && c.InProcess > 0 {
		c.RequestedAt = c.now()
		return
	}
	c.RequestedAt = time.Time{}
	c.Status = c.StatusOnSave
	if c.Status == model.SaveComplete {
		c.saved = c.pending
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
	c.saved = c.pending
	return c.Status
}

// runningConfig is the configuration a save would store, as text that is equal
// for equal configurations: a value that was changed and changed back leaves no
// trace. Measured values such as the link are left out.
func (s *State) runningConfig() string {
	if isSwitchportModel(s.mustModel()) {
		// Written out, so that a default filled in later is not a change.
		for port := range s.Ports {
			s.switchportDefaults(port)
		}
	}
	type portConfig struct {
		Admin, FlowControl                                  bool
		Mode                                                int
		Description                                         string
		KeptType                                            int
		Speed, AutonegAdmin, SpeedAdmin, GoAheadDuplexAdmin string
	}
	ports := map[int]portConfig{}
	for port, p := range s.Ports {
		description := "" // clearing one leaves nil on some protocols
		if p.Description != nil {
			description = *p.Description
		}
		ports[port] = portConfig{p.Admin, p.FlowControl, s.switchportMode(port), description, p.portType(),
			p.physicalMode(), p.autonegAdmin(), p.speedAdmin(), p.duplexAdminMode()}
	}
	poe := map[int]bool{}
	for port, p := range s.Poe {
		poe[port] = p.Admin
	}
	poeConfig := map[int]PoeConfigSim{}
	for port, c := range s.PoeConfig {
		c.HighPower, c.MaxPowerMw, c.Class = false, 0, 0 // of the port and its device
		poeConfig[port] = c
	}
	type vlanConfig struct {
		Name                             string
		Member, Untagged, ConfiguredOnly []int
	}
	vlans := map[int]vlanConfig{}
	for vid, v := range s.Vlans {
		// The untagged bit of a port outside the VLAN is left out: excluding a
		// port keeps it (see setPortVlan), and it means nothing there.
		in, untagged := v.Configured(), map[int]bool{}
		for port := range in {
			untagged[port] = v.Untagged[port]
		}
		vlans[vid] = vlanConfig{v.Name, sliceFromPortSet(v.Member), sliceFromPortSet(untagged), sliceFromPortSet(v.ConfiguredOnly)}
	}
	allowed := map[int][]byte{}
	for port, bitmap := range s.SwitchportAllowedVlans {
		allowed[port] = bytes.TrimRight(bitmap, "\x00") // a SET may be shorter
	}
	generalLists := func(lists map[int]map[int]bool) map[int][]int {
		out := map[int][]int{}
		for port, vlans := range lists {
			out[port] = sliceFromPortSet(vlans)
		}
		return out
	}
	services := cloneServicesMap(s.Services)
	for name, service := range services {
		service.Generating, service.GeneratingShows = "", 0 // work, not configuration
		if name == "https" {
			service.Present = "" // the certificate is a file of its own
		}
		services[name] = service
	}
	var hostKey any
	if s.sshHostKey != nil {
		hostKey = s.sshHostKey.Public()
	}
	syslog := s.Syslog
	syslog.Collectors = append([]SyslogCollectorSim{}, syslog.Collectors...) // nil and empty are the same
	mgmtIPv6 := s.MgmtIPv6
	mgmtIPv6.Addresses = append([]IPv6AddressSim{}, mgmtIPv6.Addresses...)
	text, err := json.Marshal([]any{
		ports, poe, poeConfig, vlans, s.Pvids, s.Hostname, s.Mgmt, mgmtIPv6, syslog, s.Users, services,
		s.SwitchportAccessVlan, s.SwitchportNativeVlan, allowed,
		generalLists(s.SwitchportGeneralUntagged), generalLists(s.SwitchportGeneralTagged), s.accessConfig(), s.Dot1qVLANsOff, hostKey,
	})
	if err != nil {
		panic(fmt.Errorf("virtual: the configuration does not encode: %w", err)) // only a bug can do this
	}
	return string(text)
}

// Unsaved reports whether the configuration differs from what was last saved,
// whichever protocol changed or saved it. A switch from NewVirtualSwitch starts
// with its configuration saved; a State made in another way does not. Hold
// LockState while a switch is running.
func (s *State) Unsaved() bool {
	s.SaveConfig.StatusNow()
	return s.runningConfig() != s.SaveConfig.saved.text
}

// toSave is the running configuration as a save stores it.
func (s *State) toSave() savedConfig {
	text := s.runningConfig() // first, since it fills in defaults
	config := NewState(s.ModelKey)
	config.copyConfig(s)
	return savedConfig{text, config}
}

// saveNow saves the configuration at once, as the CLI's "write memory" does. It
// also replaces what an SNMP save in flight will store.
func (s *State) saveNow() {
	running := s.toSave()
	s.SaveConfig.saved, s.SaveConfig.pending = running, running
}

// saveAndLog is saveNow for a save that a switch may note in its log.
func (s *State) saveAndLog() {
	s.saveNow()
	if s.SaveConfig.Logs {
		s.SaveConfig.logged++
	}
}

// savedByCLI is what "write memory" does and answers. worked is false if nothing was saved.
func (s *State) savedByCLI() (answer string, worked bool) {
	c := &s.SaveConfig
	if c.Refuse || c.StatusOnSave == model.SaveFailed {
		return "Config file 'startup-config' created successfully.\n\nConfiguration Not Saved!", false
	}
	s.saveAndLog()
	return cmp.Or(c.Answer, "Configuration Saved!"), true
}

// renderLogBuffer is "show logging buffered". The labels are from NETGEAR's manuals and
// the line is that of a real S3300, with another number each time.
func (s *State) renderLogBuffer() string {
	lines := []string{
		cliDotted("Buffered (In-Memory) Logging", "enabled"),
		cliDotted("Buffered Logging Wrapping Behavior", "On"),
		cliDotted("Buffered Log Count", strconv.Itoa(s.SaveConfig.logged)), "",
	}
	if s.SaveConfig.Log != "" {
		lines = append(lines, s.SaveConfig.Log)
	}
	for i := range s.SaveConfig.logged {
		lines = append(lines, fmt.Sprintf("<14> Aug  3 02:21:02 sw-netgear-s3300-1-1 UNITMGR[emWeb]: unitmgr.c(6932) %d "+
			"%%%% Configuration propagation successful for config type 0", 106831+i))
	}
	return strings.Join(lines, "\n")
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
		s.SaveConfig.start(s.toSave())
	}
}

func (s *State) saveStatusValue() string {
	return strconv.Itoa(int(s.SaveConfig.StatusNow()))
}
