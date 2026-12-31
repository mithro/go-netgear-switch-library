package capabilities

import (
	"fmt"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// poeBudget is the verdict on "get_poe_budget". It asks the refusals of the
// readers themselves, so the table and the code cannot drift.
func poeBudget(m *model.SwitchModel, backend model.Backend, op Operation) Capability {
	c := Capability{ModelKey: m.Key, Backend: backend, Operation: op, Support: SupportSupported}
	if m.PoEPortCount == 0 {
		c.Support, c.Reason = noPSE(m)
		return c
	}
	refusal := fastpath.PoEBudgetRefusal // SSH and telnet
	switch backend {
	case model.BackendSSH, model.BackendTelnet:
		if m.Key == "m4300-16x" {
			c.Caveat = "the output of \"show poe\" is known only from a manual, whose sample gives the powers without a unit: " +
				"if the switch does too, they are left out and PowerUnitConfirmed is false. To settle it, record \"show poe\""
		}
	case model.BackendSNMP:
		refusal = snmp.PoEBudgetRefusal
		if m.SNMPPoEBudget != nil && m.SNMPPoEBudget.UnitInferred {
			c.Caveat = fmt.Sprintf("model %q gives bare numbers, and that they are watts is inferred, "+
				"not measured: PowerUnitConfirmed is false", m.Key)
		}
	case model.BackendNSDP:
		refusal = nsdp.PoEBudgetRefusal
	case model.BackendHTTP:
		refusal = webui.PoEBudgetRefusal
	}
	if reason, unverified := refusal(m); unverified {
		c.Support, c.Reason = SupportUnverified, reason
	} else if reason != "" {
		c.Support, c.Reason = SupportUnsupported, reason
	}
	return c
}
