package model

import (
	"fmt"
	"strings"
)

// Service names one of a switch's management services.
type Service string

// The services. [ServiceSNMP] and [ServiceNSDP] can be neither read nor switched; they are
// here so that asking for them gives the reason.
const (
	ServiceHTTP   Service = "http"
	ServiceHTTPS  Service = "https"
	ServiceTelnet Service = "telnet"
	ServiceSSH    Service = "ssh"
	ServiceSNMP   Service = "snmp"
	ServiceNSDP   Service = "nsdp"
)

// SwitchableServices lists the services that can be turned on and off, in the
// order in which the command line reports them. Treat it as read-only.
var SwitchableServices = []Service{ServiceHTTP, ServiceHTTPS, ServiceTelnet, ServiceSSH}

// CheckSwitchable returns nil if s can be turned on and off on some model. For
// [ServiceSNMP] and [ServiceNSDP] the error wraps [ErrUnsupportedCapability], and for any other name
// [ErrConfig].
func (s Service) CheckSwitchable() error {
	var names []string
	for _, known := range SwitchableServices {
		if s == known {
			return nil
		}
		names = append(names, string(known))
	}
	if s == ServiceSNMP {
		return fmt.Errorf("the SNMP commands in NETGEAR's manuals for the M4300 (12.0.15) and GSM7252PS (10.0) "+
			"have none that turns SNMP on or off, only settings for who may use it: see add_snmp_community, change_snmp_community and remove_snmp_community: %w",
			ErrUnsupportedCapability)
	}
	if s == ServiceNSDP {
		return fmt.Errorf("whether NSDP is on can be neither read nor changed on any model: "+
			"no page or command for it was ever captured: %w", ErrUnsupportedCapability)
	}
	return fmt.Errorf("unknown service %q: it must be one of %s: %w", string(s), strings.Join(names, ", "), ErrConfig)
}

// SetServiceResult is what turning a service on or off did.
type SetServiceResult struct {
	// Before is the state just before.
	Before ServiceStatus `json:"before"`
	// After is the state read back. If Changed is false it is Before.
	After ServiceStatus `json:"after"`
	// Changed is false if the service was as asked already, so that nothing was
	// sent.
	Changed bool `json:"changed"`
	// StillOn lists the services that were on at the end. Nobody has tried to log
	// in to them.
	StillOn []Service `json:"still_on"`
	// Warnings are sentences for a person: what else the service needs, what is
	// not known, and that the change is not saved. It is empty only if nothing was
	// sent.
	Warnings []string `json:"warnings"`
}
