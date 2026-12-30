package poe

import (
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestWordsKeepWhatTheyDoNotKnow(t *testing.T) {
	if Priority("") != nil || PowerMode(" ") != nil {
		t.Error("an empty text has a value")
	}
	for text, want := range map[string]model.PoEDetectionType{
		"802.3af 4point Only": model.PoEDetectionTypeDot3AF4Point,
		"None":                model.PoEDetectionTypeNone,
		"New Method":          "New Method",
	} {
		if got := DetectionType(text); *got != want {
			t.Errorf("DetectionType(%q) = %q, want %q", text, *got, want)
		}
	}
	for text, want := range map[string]model.PoEClass{"Class4": "4", "0": "0", "Unknown": "unknown", "Class8": "8"} {
		if got := Class(text); *got != want {
			t.Errorf("Class(%q) = %q, want %q", text, *got, want)
		}
	}
	if got := LimitType("USER"); *got != model.PoELimitTypeUser {
		t.Errorf("LimitType(USER) = %q", *got)
	}
}

func TestMilliwatts(t *testing.T) {
	for _, tc := range []struct {
		number, unit string
		want         int
	}{{"3500", "mW", 3500}, {"4.50", "W", 4500}, {"126.2", "Watts", 126200}, {"384", "Watt", 384000}, {"0", "mW", 0}} {
		got, err := Milliwatts(tc.number, tc.unit)
		if err != nil || got == nil || *got != tc.want {
			t.Errorf("Milliwatts(%q, %q) = %v, %v; want %d", tc.number, tc.unit, got, err, tc.want)
		}
	}
	if got, err := Milliwatts("", "mW"); got != nil || err != nil {
		t.Errorf("an empty number = %v, %v; want nil", got, err)
	}
	for _, bad := range [][2]string{{"5", ""}, {"5", "kW"}, {"-5", "mW"}, {"5 ", "mW"}, {"nan", "W"}, {"inf", "W"}, {"1e3", "W"}, {"12345678901", "W"}} {
		if got, err := Milliwatts(bad[0], bad[1]); err == nil {
			t.Errorf("Milliwatts(%q, %q) = %d, want an error", bad[0], bad[1], *got)
		}
	}
}

func TestCheckEveryPort(t *testing.T) {
	m := &model.SwitchModel{Key: "test", PoEPortCount: 2}
	for want, ports := range map[string][]int{
		"":                   {2, 1},
		"did not list [2]":   {1},
		"more than once":     {1, 1, 2},
		"also listed port 3": {1, 2, 3},
		"did not list [1 2]": nil,
		"also listed port 0": {0, 1, 2},
	} {
		statuses := make([]model.PoEStatus, len(ports))
		for i, port := range ports {
			statuses[i].Port = port
		}
		err := CheckEveryPort(m, statuses)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("ports %v: error = %v, want %q", ports, err, want)
		}
	}
}
