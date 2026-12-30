package snmp

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestGoSNMPClientRefusesAHostWithAPassword(t *testing.T) {
	c := NewGoSNMPClient("admin:hunter2@192.0.2.1", "c")
	vb, err := NewSetVarbind("1.3.6.1.2.1.1.5.0", "x", "s")
	if err != nil {
		t.Fatal(err)
	}
	_, getErr := c.Get(context.Background(), []string{"1.3.6.1.2.1.1.5.0"})
	_, walkErr := c.Walk(context.Background(), "1.3.6.1.2.1.1")
	for name, err := range map[string]error{"Get": getErr, "Walk": walkErr, "Set": c.Set(context.Background(), vb)} {
		if !errors.Is(err, model.ErrConfig) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: err = %v, want ErrConfig without the password", name, err)
		}
	}
}
