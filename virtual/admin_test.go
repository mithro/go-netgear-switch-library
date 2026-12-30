package virtual

import (
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
)

// No NSDP code is known for 2.5 Gbit/s, but a port with such a link has link.
func TestNSDPLinkOfAnotherSpeed(t *testing.T) {
	st := SeedGS110EMX()
	st.Ports[9].Link, st.Ports[9].Speed = true, 2500
	for _, tlv := range st.NsdpTlvs(map[nsdp.Tag]bool{nsdp.TagPortStatus: true}) {
		status, err := nsdp.ParsePortStatus(tlv.Value)
		if err != nil {
			t.Fatal(err)
		}
		if status.PortID == 9 && (status.Speed == model.LinkSpeedDown || status.Speed.SpeedMbps() != 0) {
			t.Errorf("port 9 has the speed code %#x, want an unknown one", byte(status.Speed))
		}
	}
}
