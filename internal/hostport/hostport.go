// Package hostport takes a switch's host apart, with or without a port.
package hostport

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Split takes the port, if any, and the brackets of an IPv6 address off host. An IPv6
// address needs brackets if there is a port. Nothing after the last colon is no port.
//
// A port that is no number from 1 to 65535 returns an error wrapping [model.ErrConfig].
func Split(host string) (name, port string, err error) {
	name, port, err = net.SplitHostPort(host)
	if err != nil { // no port
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			return host[1 : len(host)-1], "", nil
		}
		return host, "", nil
	}
	if port != "" {
		err = CheckPort(port)
	}
	if err != nil {
		err = fmt.Errorf("host %q: %w", host, err)
	}
	return name, port, err
}

// CheckPort returns an error wrapping [model.ErrConfig] unless port is a number from 1 to
// 65535.
func CheckPort(port string) error {
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("%q is not a port from 1 to 65535: %w", port, model.ErrConfig)
	}
	return nil
}
