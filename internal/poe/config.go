package poe

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Unlike the other errors of this package, those about a change wrap the error of
// package model that says what is wrong with it: they do not depend on a backend.

// MinLimitMw is the lowest power limit that the web pages and the manuals allow.
const MinLimitMw = 3000

// MostPortMw is more than any PoE port delivers: IEEE 802.3bt ends at 99.9 W. A limit above
// it is in another unit.
const MostPortMw = 100_000

// dot3AFMw is the most that a port delivers under IEEE 802.3af, at its own end of the cable.
const dot3AFMw = 15400

// CheckChange returns an error if c can work on no switch: it changes nothing, has a word
// that none has or a power limit that no port can have, or names a power limit together
// with a limit type with which it does not count.
func CheckChange(c model.PoEConfig) error {
	if c == (model.PoEConfig{}) {
		return fmt.Errorf("the change of the PoE configuration names no setting: %w", model.ErrConfig)
	}
	for _, err := range []error{check(c.Priority), check(c.PowerMode), check(c.LimitType), check(c.DetectionType)} {
		if err != nil {
			return err
		}
	}
	if limit := c.PowerLimitMw; limit != nil && (*limit < MinLimitMw || *limit > MostPortMw) {
		return fmt.Errorf("%w: a power limit of %d mW is outside %d-%d mW, and a port can allow less: %w", model.ErrNothingChanged, *limit, MinLimitMw, MostPortMw, model.ErrConfig)
	}
	if c.PowerLimitMw != nil && c.LimitType != nil {
		for _, other := range []model.PoELimitType{model.PoELimitTypeClass, model.PoELimitTypeNone} {
			if strings.EqualFold(string(*c.LimitType), string(other)) {
				return fmt.Errorf("%w: a power limit counts only with the limit type %q, and the change names the limit type %q: %w",
					model.ErrNothingChanged, model.PoELimitTypeUser, other, model.ErrConfig)
			}
		}
	}
	return nil
}

func check[T interface{ Check() error }](word *T) error {
	if word == nil {
		return nil
	}
	return (*word).Check()
}

// Code returns the code, or the page's own word, that means want. codes has all
// that the switch offers for the setting.
func Code[K cmp.Ordered, T ~string](setting string, want T, codes map[K]T) (K, error) {
	var offered []string
	for _, code := range slices.Sorted(maps.Keys(codes)) {
		if strings.EqualFold(string(codes[code]), string(want)) {
			return code, nil
		}
		offered = append(offered, fmt.Sprintf("%q", codes[code]))
	}
	var none K
	return none, fmt.Errorf("the PoE %s %q is not one that this switch offers (%s): %w",
		setting, want, strings.Join(offered, ", "), model.ErrUnsupportedCapability)
}

// CheckLimit returns an error unless the limit that c gives to a port, which is now
// as in before, can take effect. stepMw is the smallest step the switch stores. It is
// for before the change, so the error also wraps [model.ErrNothingChanged].
func CheckLimit(c model.PoEConfig, before model.PoEStatus, stepMw int) error {
	if err := checkNewLimit(c, before, stepMw); err != nil {
		return fmt.Errorf("%w: %w", model.ErrNothingChanged, err)
	}
	return nil
}

func checkNewLimit(c model.PoEConfig, before model.PoEStatus, stepMw int) error {
	limitType := wantedLimitType(c, before)
	switch {
	case c.PowerLimitMw != nil && !isUser(limitType):
		return fmt.Errorf("PoE port %d: a power limit counts only with the limit type %q, and this port would have %s: %w",
			before.Port, model.PoELimitTypeUser, text(limitType), model.ErrConfig)
	case c.PowerLimitMw != nil:
		return checkLimit(*c.PowerLimitMw, before, stepMw)
	case !isUser(limitType) || isUser(before.LimitType):
		return nil
	case before.PowerLimitMw == nil:
		return fmt.Errorf("PoE port %d: the switch shows no power limit, so name a limit too: %w", before.Port, model.ErrConfig)
	}
	// The limit that the switch has stored did not count until now. It may be 0.
	if err := checkLimit(*before.PowerLimitMw, before, stepMw); err != nil {
		return fmt.Errorf("the limit that the switch has stored would now count, so name a limit too: %w", err)
	}
	return nil
}

// CheckDraw returns an error if c allows a port less power than it delivers now, which
// before must say, since that could cut off the device. It needs force, so the error wraps
// [model.ErrProtectedPort]. A value that the port has already takes nothing away. A device
// can draw more later, and then nothing warns.
func CheckDraw(c model.PoEConfig, before model.PoEStatus) error {
	if before.PowerMw == nil {
		return nil // PoE is off
	}
	refuse := func(most int, what string) error {
		return fmt.Errorf("PoE port %d delivers %d mW now, and %s %d mW, so its device could lose its power. "+
			"Nothing was changed; pass force=true to do it anyway: %w", before.Port, *before.PowerMw, what, most, model.ErrProtectedPort)
	}
	if c.PowerLimitMw != nil || c.LimitType != nil {
		limit := cmp.Or(c.PowerLimitMw, before.PowerLimitMw)
		same := isUser(before.LimitType) && limit != nil && before.PowerLimitMw != nil && *limit == *before.PowerLimitMw
		if isUser(wantedLimitType(c, before)) && limit != nil && *limit < *before.PowerMw && !same {
			return refuse(*limit, "the limit would be")
		}
	}
	// The GSM7252PS calls 802.3af "Disable": no high power.
	if c.PowerMode != nil && *before.PowerMw > dot3AFMw && !strings.EqualFold(text(c.PowerMode), text(before.PowerMode)) &&
		(strings.EqualFold(string(*c.PowerMode), string(model.PoEPowerModeDot3AF)) || strings.EqualFold(string(*c.PowerMode), "Disable")) {
		return refuse(dot3AFMw, fmt.Sprintf("the power mode %s allows at most", *c.PowerMode))
	}
	return nil
}

func checkLimit(limit int, before model.PoEStatus, stepMw int) error {
	switch {
	case before.MaxPowerMw == nil:
		return fmt.Errorf("PoE port %d: the switch does not say how much power the port can deliver, so the limit cannot be checked: %w",
			before.Port, model.ErrConfig)
	case limit < MinLimitMw || limit > *before.MaxPowerMw:
		return fmt.Errorf("PoE port %d: a power limit of %d mW is outside %d-%d mW: %w",
			before.Port, limit, MinLimitMw, *before.MaxPowerMw, model.ErrConfig)
	case limit%stepMw != 0:
		return fmt.Errorf("PoE port %d: this switch stores power limits in steps of %d mW, so not %d mW: %w",
			before.Port, stepMw, limit, model.ErrConfig)
	}
	return nil
}

// Verify returns a [model.WriteVerificationError] unless after is before with the
// changes of c. It does not compare what the port is doing, nor how much power it
// can deliver, which may follow the mode. A limit is compared only when it is the
// user's: with another type the switch may show what it likes.
func Verify(c model.PoEConfig, before, after model.PoEStatus) error {
	var wrong []string
	differs := func(name, want, got string, asked bool) {
		switch {
		case strings.EqualFold(want, got):
		case asked:
			wrong = append(wrong, fmt.Sprintf("the %s is %s, not %s", name, got, want))
		default:
			wrong = append(wrong, fmt.Sprintf("the %s changed too, from %s to %s", name, want, got))
		}
	}
	differs("PoE state (on)", fmt.Sprint(before.AdminEnabled), fmt.Sprint(after.AdminEnabled), false)
	differs("priority", text(cmp.Or(c.Priority, before.Priority)), text(after.Priority), c.Priority != nil)
	differs("power mode", text(cmp.Or(c.PowerMode, before.PowerMode)), text(after.PowerMode), c.PowerMode != nil)
	limitType := wantedLimitType(c, before)
	differs("limit type", text(limitType), text(after.LimitType), c.LimitType != nil)
	if isUser(limitType) {
		differs("power limit in mW", text(cmp.Or(c.PowerLimitMw, before.PowerLimitMw)), text(after.PowerLimitMw), c.PowerLimitMw != nil)
	}
	differs("detection type", text(cmp.Or(c.DetectionType, before.DetectionType)), text(after.DetectionType), c.DetectionType != nil)
	if len(wrong) == 0 {
		return nil
	}
	return &model.WriteVerificationError{
		Msg:    fmt.Sprintf("the PoE configuration of port %d did not read back as requested: %s", before.Port, strings.Join(wrong, "; ")),
		Before: ConfigText(before), After: ConfigText(after),
	}
}

// ConfigText is the configuration of a port as text, since %v prints addresses for it.
func ConfigText(s model.PoEStatus) string {
	return fmt.Sprintf("on: %t, priority: %s, mode: %s, limit type: %s, limit in mW: %s, detection: %s", s.AdminEnabled,
		text(s.Priority), text(s.PowerMode), text(s.LimitType), text(s.PowerLimitMw), text(s.DetectionType))
}

func wantedLimitType(c model.PoEConfig, before model.PoEStatus) *model.PoELimitType {
	return cmp.Or(c.LimitType, before.LimitType)
}

func isUser(t *model.PoELimitType) bool {
	return t != nil && strings.EqualFold(string(*t), string(model.PoELimitTypeUser))
}

func text[T any](v *T) string {
	if v == nil {
		return "not reported"
	}
	return fmt.Sprint(*v)
}
