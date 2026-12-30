package nsdp

import (
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestNewUDPClientRefusesAHostWithAPassword(t *testing.T) {
	_, err := NewUDPClient("admin:hunter2@192.0.2.1")
	if !errors.Is(err, model.ErrConfig) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("err = %v, want ErrConfig without the password", err)
	}
}
