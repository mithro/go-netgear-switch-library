package virtual

import "net"

// hangsUp reports whether service is off in Services and new clients of it are turned
// away. A service that is not in there counts as on, since the model shows nothing of it.
func (s *State) hangsUp(service string) bool {
	s.LockState()
	defer s.UnlockState()
	sim, known := s.Services[service]
	return s.down() || known && !sim.Enabled && !s.servedOff[service]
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
		if !l.state.hangsUp(l.service) {
			return l.state.untilRestart(conn), nil
		}
		_ = conn.Close()
	}
}
