package virtual

// restart.go is what a reboot does to a fake that really restarts. No switch was ever
// recorded while it restarted. "Restarting" in doc.go says what is known from where.

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"slices"
	"time"
)

// RestartSim is whether a reboot restarts the fake, and how. Without Restarts, the
// default, a reboot is only counted in State.Reboots.
//
// A restart brings back the configuration that was last saved, over whichever protocol,
// and loses a save over SNMP that was still in process. What is configured is what
// State.Unsaved compares. It sets the counters, the uptime and the event log to nothing,
// and ends every session and connection. What the switch sees of its neighbours, such as
// links, addresses and sensors, stays, except that a port which the restart turns on
// again also has its link again. Certificates stay too, also one that was deleted stays
// deleted, and so does the status of the last save. SSH host keys go back with the services,
// also one that was copied to the switch.
// A key or certificate that is being made is not made.
type RestartSim struct {
	// Restarts makes a reboot restart the fake.
	Restarts bool
	// Down is how long nothing answers afterwards. SNMP, NSDP and the console are
	// silent then. The other servers hang up on new clients, where a real switch would
	// not answer, since a fake cannot do that without giving up its port.
	Down time.Duration
}

// WithRestart makes a reboot restart the switch, which then answers nothing for down. See
// [RestartSim].
func WithRestart(down time.Duration) Option {
	return func(v *VirtualSwitch) { v.State.Restart = RestartSim{Restarts: true, Down: down} }
}

// boot is what belongs to the time between two restarts.
type boot struct {
	number int       // of restarts before it
	upAt   time.Time // when it began to answer

	// ended is cancelled when the switch restarts, to close the connections of this boot.
	ended context.Context //nolint:containedctx // it is this boot's lifetime, not a call's
	end   context.CancelFunc
}

// currentBoot is s.boot, also on a State that was not made by NewState. Hold the lock.
func (s *State) currentBoot() *boot {
	if s.boot == nil {
		s.boot = newBoot(0, time.Time{})
	}
	return s.boot
}

// bootNow is currentBoot for a caller without the lock.
func (s *State) bootNow() *boot {
	s.lockForSNMPRead()
	defer s.UnlockState()
	return s.currentBoot()
}

func newBoot(number int, upAt time.Time) *boot {
	b := &boot{number: number, upAt: upAt}
	b.ended, b.end = context.WithCancel(context.Background())
	return b
}

// reboot counts a reboot and restarts the fake if it is set to. The caller calls hangUp
// once it has sent its last answer: it closes every connection. Hold the lock for reboot.
func (s *State) reboot() (hangUp func()) {
	s.Reboots++
	if !s.Restart.Restarts {
		return func() {}
	}
	save := &s.SaveConfig
	if save.SavesAtOnce {
		s.saveNow()
	}
	s.loadSaved()
	save.RequestedAt, save.logged = time.Time{}, 0

	for _, port := range s.Ports {
		for _, counter := range port.counters() {
			if *counter != nil { // nil is one that the switch does not have
				*counter = new(uint64)
			}
		}
	}
	for _, port := range s.Poe {
		port.CliStatusLagReads = 0
	}
	if s.EventLog != nil {
		s.EventLog = &EventLogSim{}
	}

	ended := s.currentBoot()
	hangUp = ended.end
	s.boot = newBoot(ended.number+1, time.Now().Add(s.Restart.Down))
	return hangUp
}

// down reports whether the switch is still restarting. Hold the lock.
func (s *State) down() bool { return time.Now().Before(s.currentBoot().upAt) }

// loadSaved makes the configuration that was last saved the running one. A State that has
// never saved keeps what it has. Hold the lock.
func (s *State) loadSaved() {
	s.SaveConfig.StatusNow() // finishes a save whose time is up
	if saved := s.SaveConfig.saved.config; saved != nil {
		s.copyConfig(saved)
	}
}

// copyConfig copies the configuration of from, which is the part of a State that
// runningConfig compares, into s. It leaves alone what is measured on a port that both have.
func (s *State) copyConfig(from *State) {
	for port, p := range clonePortsMap(from.Ports) {
		now, known := s.Ports[port]
		if !known {
			s.Ports[port] = p
			continue
		}
		if now.Admin != p.Admin {
			now.Link = p.Link
		}
		now.Admin, now.FlowControl, now.Description = p.Admin, p.FlowControl, p.Description
		now.PhysicalMode, now.KeptType, now.AutonegAdmin = p.PhysicalMode, p.KeptType, p.AutonegAdmin
		now.SpeedAdmin, now.DuplexAdminMode = p.SpeedAdmin, p.DuplexAdminMode
	}
	for port, p := range clonePoeMap(from.Poe) {
		now, known := s.Poe[port]
		if known && now.Admin == p.Admin {
			continue
		}
		s.Poe[port] = p
		if link, both := from.Ports[port], s.Ports[port]; known && link != nil && both != nil {
			both.Link = link.Link // which turning PoE off or on changed
		}
	}
	config := maps.Clone(from.PoeConfig)
	for port, c := range config {
		if now, known := s.PoeConfig[port]; known {
			c.HighPower, c.MaxPowerMw, c.Class = now.HighPower, now.MaxPowerMw, now.Class
			config[port] = c
		}
	}
	s.PoeConfig = config

	s.Vlans, s.Pvids, s.Dot1qVLANsOff = cloneVlansMap(from.Vlans), cloneIntIntMap(from.Pvids), from.Dot1qVLANsOff
	s.SwitchportMode = cloneIntIntMap(from.SwitchportMode)
	s.SwitchportAccessVlan = cloneIntIntMap(from.SwitchportAccessVlan)
	s.SwitchportNativeVlan = cloneIntIntMap(from.SwitchportNativeVlan)
	s.SwitchportAllowedVlans = cloneIntBytesMap(from.SwitchportAllowedVlans)
	s.SwitchportGeneralUntagged = cloneIntIntBoolMap(from.SwitchportGeneralUntagged)
	s.SwitchportGeneralTagged = cloneIntIntBoolMap(from.SwitchportGeneralTagged)

	s.Hostname, s.Mgmt, s.Syslog = from.Hostname, from.Mgmt, cloneSyslogSim(from.Syslog)
	s.MgmtIPv6 = cloneMgmtIPv6(from.MgmtIPv6)
	services := cloneServicesMap(from.Services)
	for name, service := range services { // see runningConfig
		now := s.Services[name]
		service.Generating, service.GeneratingShows = "", now.GeneratingShows
		if name == "https" {
			service.Present = now.Present
		}
		services[name] = service
	}
	s.Users, s.Services, s.sshHostKey = cloneUsersSlice(from.Users), services, from.sshHostKey
	s.SNMPCommunities, s.SNMPv3Users = slices.Clone(from.SNMPCommunities), slices.Clone(from.SNMPv3Users)
}

// bootConn is a connection that ends when the switch restarts.
type bootConn struct {
	net.Conn
	boot   *boot // that accepted it
	forget func() bool
}

// untilRestart makes conn a connection of this boot. Hold the lock.
func (s *State) untilRestart(conn net.Conn) net.Conn {
	now := s.currentBoot()
	return &bootConn{conn, now, context.AfterFunc(now.ended, func() { _ = conn.Close() })}
}

func (c *bootConn) Close() error {
	c.forget()
	return c.Conn.Close()
}

// bootOf is the boot that accepted conn, or nil if no fake with a [State] did.
func bootOf(conn net.Conn) *boot {
	if over, ok := conn.(interface{ NetConn() net.Conn }); ok { // TLS
		conn = over.NetConn()
	}
	if c, ok := conn.(*bootConn); ok {
		return c.boot
	}
	return nil
}

// bootKey is the context key of the boot that accepted a connection.
type bootKey struct{}

// errRestarted ends what was going on on a serial console when the switch restarted.
var errRestarted = errors.New("virtual: the switch has restarted")

// bootLine is a serial line, which stays when the switch restarts. The switch does not
// notice what is typed while it is down. The first key after a restart is not read but
// gives errRestarted, until next is called.
type bootLine struct {
	io.Reader
	state *State
	boot  *boot
	kept  []byte // typed since the restart
}

func (l *bootLine) restarted() bool { return l.state.bootNow() != l.boot }

func (l *bootLine) next() { l.boot = l.state.bootNow() }

func (l *bootLine) Read(p []byte) (int, error) {
	if len(l.kept) > 0 && !l.restarted() {
		n := copy(p, l.kept)
		l.kept = l.kept[n:]
		return n, nil
	}
	for {
		n, err := l.Reader.Read(p)
		l.state.lockForSNMPRead()
		down, same := l.state.down(), l.state.currentBoot() == l.boot
		l.state.UnlockState()
		switch {
		case err != nil || !down && same:
			return n, err
		case !down:
			l.kept = slices.Clone(p[:n])
			return 0, errRestarted
		}
	}
}
