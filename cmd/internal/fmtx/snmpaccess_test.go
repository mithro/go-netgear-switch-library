package fmtx

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// A name need not be text, and JSON would put U+FFFD in place of what is none.
func TestNamedSNMPAccessWithBytes(t *testing.T) {
	community := func(name string) model.SNMPCommunity {
		return model.SNMPCommunity{Name: model.NewSNMPCommunityName(name), NameLength: len(name)}
	}
	named := WithNames(model.SNMPAccess{Communities: []model.SNMPCommunity{community("test-\xff"), community("test-ro")}, UsersRefused: true})
	text, err := json.Marshal(named)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"name":null,"name_hex":"746573742dff"`, `"name":"test-ro"}`, `"users_refused":true`} {
		if !strings.Contains(string(text), want) {
			t.Errorf("no %s in %s", want, text)
		}
	}
	if table := NamedSNMPAccessText(named); !strings.Contains(table, `"test-\xff"`) || !strings.Contains(table, "SNMPv3 users: not known, since the switch refused to show them") {
		t.Errorf("table:\n%s", table)
	}
}
