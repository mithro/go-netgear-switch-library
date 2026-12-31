package fmtx

import (
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The expected text and JSON are what Python PRs #39 and #44 print for the same
// values.
func TestPoe(t *testing.T) {
	poe := []model.PoEStatus{
		{Port: 1, AdminEnabled: true, Detect: model.PoEDetectDelivering, PowerMw: model.Ptr(15400),
			PowerMode: model.Ptr(model.PoEPowerModeDot3AT), Priority: model.Ptr(model.PoEPriorityLow),
			LimitType: model.Ptr(model.PoELimitTypeUser), PowerLimitMw: model.Ptr(15400), MaxPowerMw: model.Ptr(30000),
			DetectionType: model.Ptr(model.PoEDetectionTypeDot3AF4Point), PdClass: model.Ptr(model.PoEClass4)},
		{Port: 2, Detect: model.PoEDetectDisabled},
	}
	want := "Port  Admin     Detect      Power(mW)  Class  Priority  Mode     LimitType  Limit(mW)  Max(mW)  Detection          \n" +
		"1     enabled   delivering  15400      4      low       802.3at  user       15400      30000    802.3af 4point only\n" +
		"2     disabled  disabled    -          -      -         -        -          -          -        -                  "
	if got := PoeTable(poe); got != want {
		t.Errorf("PoeTable() =\n%s\nwant\n%s", got, want)
	}
	got, err := ToJSON(poe[:1])
	if err != nil {
		t.Fatal(err)
	}
	if want := `[
  {
    "port": 1,
    "admin_enabled": true,
    "detect": "delivering",
    "power_mw": 15400,
    "power_mode": "802.3at",
    "priority": "low",
    "limit_type": "user",
    "power_limit_mw": 15400,
    "max_power_mw": 30000,
    "detection_type": "802.3af 4point only",
    "pd_class": "4"
  }
]`; got != want {
		t.Errorf("JSON =\n%s\nwant\n%s", got, want)
	}
}

func TestPoeBudget(t *testing.T) {
	b := []model.PoEBudget{{Group: 1, NominalMw: model.Ptr(384000), ConsumedMw: model.Ptr(10000),
		OperStatus: model.Ptr(model.PoESupplyOn), ThresholdPercent: model.Ptr(95)}}
	table := "Group  Status  Nominal(mW)  Consumed(mW)  Threshold(%)\n" +
		"1      on      384000       10000         95          "
	if got, want := PoeBudgetTable(b), table+"\nUNCONFIRMED UNIT: this switch gives bare numbers. "+
		"That they are watts is inferred, not measured."; got != want {
		t.Errorf("PoeBudgetTable() =\n%s\nwant\n%s", got, want)
	}
	got, err := ToJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if want := `[
  {
    "group": 1,
    "nominal_mw": 384000,
    "consumed_mw": 10000,
    "oper_status": "on",
    "threshold_percent": 95,
    "power_unit_confirmed": false
  }
]`; got != want {
		t.Errorf("JSON =\n%s\nwant\n%s", got, want)
	}
	unknown := []model.PoEBudget{{Group: 1, ThresholdPercent: model.Ptr(90)}}
	if got := PoeBudgetTable(unknown); !strings.Contains(got, "1      -       -            -             90") ||
		!strings.HasSuffix(got, "in which unit, so they are left out.") || strings.Contains(got, "inferred") {
		t.Errorf("PoeBudgetTable() of an unknown unit =\n%s", got)
	}
	b[0].PowerUnitConfirmed = true
	if got := PoeBudgetTable(b); got != table {
		t.Errorf("PoeBudgetTable() of a confirmed unit =\n%s\nwant\n%s", got, table)
	}
}
