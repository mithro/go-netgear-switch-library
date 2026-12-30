package snmp

import (
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// 6 is what port 6 of a GSM7252PS answered, and 5 is a test in RFC 3621.
func TestOtherFaultIsAFault(t *testing.T) {
	for code, want := range map[int64]model.PoEDetect{4: model.PoEDetectFault, 5: model.PoEDetectUnknown, 6: model.PoEDetectFault} {
		ports, err := ParsePoe([]Row{NewIntRow(PethPsePortAdmin+".1.1", 1), NewIntRow(PethPsePortDetect+".1.1", code)}, nil)
		if err != nil || ports[0].Detect != want {
			t.Errorf("detection status %d = %+v, %v, want %s", code, ports, err, want)
		}
	}
}
