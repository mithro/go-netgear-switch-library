package virtual

import "net"

// serviceOff reports whether service is off in Services. One that is not in there counts
// as on, since the model shows nothing of it.
func (s *State) serviceOff(service string) bool {
	s.LockState()
	defer s.UnlockState()
	sim, known := s.Services[service]
	return known && !sim.Enabled
}

// serviceListener hangs up on new clients while service is off in State.Services. A
// switch would refuse the connection, which a fake cannot do without giving up its port.
type serviceListener struct {
	net.Listener
	state   *State
	service string
	// serve is set while clients are served although the service is off, which ends once
	// it has been seen on. Only Accept uses it.
	serve bool
}

// untilTurnedOff returns ln, which serves service also if it is off already. The seed of
// the gsm7252ps has telnet off, as the switch had, and a fake without it would be of
// less use.
func untilTurnedOff(ln net.Listener, state *State, service string) *serviceListener {
	return &serviceListener{Listener: ln, state: state, service: service, serve: true}
}

func (l *serviceListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		off := l.state.serviceOff(l.service)
		if !off {
			l.serve = false
		}
		if !off || l.serve {
			return conn, nil
		}
		_ = conn.Close()
	}
}
