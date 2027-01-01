package nsdp

import (
	"fmt"

	"github.com/mithro/go-netgear-switch-library/model"
)

// settings says where the web UI of a model has its setting for NSDP, FROM NETGEAR'S
// MANUALS AND RELEASE NOTES, and for the GS105PE also from the help text of the GS305E.
// None of these pages was ever captured, see NSDP-1 in docs/hardware-findings.md.
var settings = map[string]string{
	"gs110emx": "System > Management > Discovery and Management; from firmware 1.0.1.4 on it has NSDP Discovery and " +
		"NSDP Management, and the second is off by default",
	"gs105pe": `System > Management > Switch Management Mode; "Web browser only", the default from firmware 1.6.0.6 on, ` +
		"by the help text of a sister model ends management with the Plus Utility",
	"gs305ep": "SETTINGS > SWITCH DISCOVERY; whether NSDP is still there from firmware 1.0.1.4 on is not known",
}

// SettingPlace says where a person finds the setting for NSDP in the web UI of m, and what
// is known about it, or "" for a model without NSDP. It comes from NETGEAR's manuals and
// release notes, and a help text of a sister model; no switch was looked at.
func SettingPlace(m *model.SwitchModel) string { return settings[m.Key] }

// SettingRefusal is the reason why the library neither reads nor changes whether NSDP is on
// on m.
func SettingRefusal(m *model.SwitchModel) string {
	if place := SettingPlace(m); place != "" {
		return "whether NSDP is on can be neither read nor changed: the page for it was never captured. " +
			"By hand it is in the web UI under " + place
	}
	return "whether NSDP is on can be neither read nor changed: no setting for it is known on this model, " +
		"with which this library does not speak NSDP"
}

// CheckSetting returns an error that wraps [model.ErrUnsupportedCapability] and says why
// NSDP cannot be turned on or off on m. No model is known where it can.
func CheckSetting(m *model.SwitchModel) error {
	return fmt.Errorf("model %q: %s: %w", m.Key, SettingRefusal(m), model.ErrUnsupportedCapability)
}
