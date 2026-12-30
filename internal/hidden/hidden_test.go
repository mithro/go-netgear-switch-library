package hidden_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// The clients that can be copied hide the secret in the copy as well.
func TestCopiesHideTheSecret(t *testing.T) {
	const secret = "do-not-show"
	client := snmp.NewGoSNMPClient("192.0.2.1", secret)
	m, err := model.GetModel("gs110emx")
	if err != nil {
		t.Fatal(err)
	}
	writer, err := nsdp.NewWriter(nil, m, secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{client, *client, writer, *writer} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(format, value); strings.Contains(got, secret) || strings.Contains(got, "{") {
				t.Errorf("%T with %s: %s", value, format, got)
			}
		}
	}
}
