package virtual

import "net"

// turnedOff reports whether service is off in Services and its clients are turned away. A
// service that is not in there counts as on, since the model shows nothing of it. Hold the
// lock.
func (s *State) turnedOff(service string) bool {
	sim, known := s.Services[service]
	return known && !sim.Enabled && !s.servedOff[service]
}

// serveUntilOn makes service answer although it is off, until it has been turned on. The
// seed of the gsm7252ps has telnet off, as the switch had, and a fake without it would be
// of less use.
func (s *State) serveUntilOn(service string) {
	s.LockState()
	defer s.UnlockState()
	if s.servedOff == nil {
		s.servedOff = map[string]bool{}
	}
	s.servedOff[service] = true // UnlockState takes it out again if the service is on
}

// serviceListener hangs up on new clients while service is off in State.Services. A
// switch would refuse the connection, which a fake cannot do without giving up its port.
type serviceListener struct {
	net.Listener
	state   *State
	service string
}

// untilTurnedOff returns ln, which serves service also if it is off already.
func untilTurnedOff(ln net.Listener, state *State, service string) *serviceListener {
	state.serveUntilOn(service)
	return &serviceListener{Listener: ln, state: state, service: service}
}

func (l *serviceListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if served := l.serve(conn); served != nil {
			return served, nil
		}
		_ = conn.Close()
	}
}

// serve returns conn as one of this boot, or nil if the service turns it away.
func (l *serviceListener) serve(conn net.Conn) net.Conn {
	l.state.LockState()
	defer l.state.UnlockState()
	if l.state.down() || l.state.turnedOff(l.service) {
		return nil
	}
	return l.state.untilRestart(conn)
}
