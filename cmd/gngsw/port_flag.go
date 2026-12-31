package main

import (
	"strconv"

	"github.com/mithro/go-netgear-switch-library/internal/hostport"
)

// portFlag is a flag for a TCP port. The one it points to stays 0 if it is not given.
type portFlag struct{ to *int }

func (p portFlag) String() string {
	if p.to == nil || *p.to == 0 {
		return ""
	}
	return strconv.Itoa(*p.to)
}

func (p portFlag) Set(text string) error {
	if err := hostport.CheckPort(text); err != nil {
		return err
	}
	port, err := strconv.Atoi(text)
	*p.to = port
	return err
}

func (portFlag) Type() string { return "port" }
