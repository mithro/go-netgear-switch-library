package poe_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/internal/poe"
	"github.com/mithro/go-netgear-switch-library/model"
)

func configured(change func(*model.PoEStatus)) model.PoEStatus {
	s := model.PoEStatus{Port: 1, AdminEnabled: true, PowerMw: model.Ptr(2000), Priority: model.Ptr(model.PoEPriorityLow),
		PowerMode: model.Ptr(model.PoEPowerModeDot3AT), LimitType: model.Ptr(model.PoELimitTypeUser), PowerLimitMw: model.Ptr(15400),
		MaxPowerMw: model.Ptr(30000), DetectionType: model.Ptr(model.PoEDetectionTypeDot3AF4Point)}
	change(&s)
	return s
}

func TestVerify(t *testing.T) {
	same := func(*model.PoEStatus) {}
	low, class := model.PoEConfig{Priority: model.Ptr(model.PoEPriority("LOW"))}, model.PoEConfig{LimitType: model.Ptr(model.PoELimitTypeClass)}
	limit := model.PoEConfig{PowerLimitMw: model.Ptr(7000)}
	for name, tc := range map[string]struct {
		config model.PoEConfig
		after  func(*model.PoEStatus)
		want   string
	}{
		"another case":   {low, same, ""},
		"other power":    {low, func(s *model.PoEStatus) { s.PowerMw, s.MaxPowerMw, s.Detect = nil, nil, "searching" }, ""},
		"off":            {low, func(s *model.PoEStatus) { s.AdminEnabled = false }, "from true to false"},
		"detection":      {low, func(s *model.PoEStatus) { s.DetectionType = nil }, "to not reported"},
		"mode":           {low, func(s *model.PoEStatus) { s.PowerMode = model.Ptr(model.PoEPowerModeLegacy) }, "from 802.3at to legacy"},
		"limit type":     {low, func(s *model.PoEStatus) { s.LimitType = model.Ptr(model.PoELimitTypeNone) }, "from user to none"},
		"limit":          {low, func(s *model.PoEStatus) { s.PowerLimitMw = model.Ptr(1) }, "from 15400 to 1"},
		"limit stays":    {limit, same, "the power limit in mW is 15400, not 7000"},
		"type stays":     {class, same, "the limit type is user, not class"},
		"limit by class": {class, func(s *model.PoEStatus) { s.LimitType, s.PowerLimitMw = class.LimitType, nil }, ""},
		"two at once":    {limit, func(s *model.PoEStatus) { s.AdminEnabled = false }, "; the power limit"},
	} {
		err := poe.Verify(tc.config, configured(same), configured(tc.after))
		var failed *model.WriteVerificationError
		if tc.want == "" && err != nil || tc.want != "" && (!errors.As(err, &failed) || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func TestCheckLimitNeedsTheMostThePortCanDeliver(t *testing.T) {
	before := configured(func(s *model.PoEStatus) { s.MaxPowerMw = nil })
	if err := poe.CheckLimit(model.PoEConfig{PowerLimitMw: model.Ptr(5000)}, before, 1); !errors.Is(err, model.ErrConfig) {
		t.Errorf("no maximum: %v", err)
	}
	if err := poe.CheckLimit(model.PoEConfig{Priority: model.Ptr(model.PoEPriorityLow)}, before, 1); err != nil {
		t.Errorf("no limit in the change: %v", err)
	}
	class := func(limit *int) model.PoEStatus {
		return configured(func(s *model.PoEStatus) { s.LimitType, s.PowerLimitMw = model.Ptr(model.PoELimitTypeClass), limit })
	}
	user := model.PoEConfig{LimitType: model.Ptr(model.PoELimitTypeUser)}
	for _, limit := range []*int{nil, model.Ptr(0), model.Ptr(2999), model.Ptr(30001), model.Ptr(7005)} {
		if err := poe.CheckLimit(user, class(limit), 10); !errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), "name a limit too") {
			t.Errorf("the stored limit would count: %v", err)
		}
	}
	if err := poe.CheckLimit(user, class(model.Ptr(7000)), 10); err != nil {
		t.Errorf("a good stored limit: %v", err)
	}
	if err := poe.CheckLimit(user, configured(func(s *model.PoEStatus) { s.PowerLimitMw = model.Ptr(0) }), 10); err != nil {
		t.Errorf("the limit counted before: %v", err)
	}
	unknown := configured(func(s *model.PoEStatus) { s.LimitType = nil })
	if err := poe.CheckLimit(model.PoEConfig{PowerLimitMw: model.Ptr(5000)}, unknown, 1); !errors.Is(err, model.ErrConfig) {
		t.Errorf("no limit type: %v", err)
	}
}
