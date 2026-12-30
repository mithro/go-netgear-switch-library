package nsdp

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestSecretsAreNotPrinted(t *testing.T) {
	const secret = "do-not-show"
	value := &Writer{password: secret, model: &model.SwitchModel{Key: "gs110emx"}}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(format, value); strings.Contains(got, secret) || got == "" {
			t.Errorf("%s: %s", format, got)
		}
	}
}
