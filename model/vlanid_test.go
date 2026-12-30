package model

import (
	"errors"
	"testing"
)

func TestCheckVLANID(t *testing.T) {
	for vlan, ok := range map[int]bool{-1: false, 0: false, 1: true, 4094: true, 4095: false, 65537: false} {
		if err := CheckVLANID(vlan, ErrHTTP); (err == nil) != ok || err != nil && !errors.Is(err, ErrHTTP) {
			t.Errorf("CheckVLANID(%d) = %v", vlan, err)
		}
	}
}
