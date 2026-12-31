package model

import (
	"fmt"
	"strconv"
	"strings"
)

// PoEPowerMode is the configured power-up mode of a PoE port.
//
// The constants are the list on the web page of an M4300-16X (firmware
// 12.0.19.15). A word outside it is kept as the switch spelled it: the GSM7252PS
// says "Disable", and no capture shows what that means there.
type PoEPowerMode string

// The power-up modes.
const (
	// PoEPowerModeDot3AF is IEEE 802.3af, up to 15.4 W. The M4300-16X and S3300
	// pages carry the word "Disable" for it, but show "802.3af".
	PoEPowerModeDot3AF PoEPowerMode = "802.3af"
	// PoEPowerModeLegacy is the mode the switch calls Legacy.
	PoEPowerModeLegacy PoEPowerMode = "legacy"
	// PoEPowerModePreDot3AT is the mode the switch calls Pre-802.3at.
	PoEPowerModePreDot3AT PoEPowerMode = "pre-802.3at"
	// PoEPowerModeDot3AT is IEEE 802.3at, up to 30 W.
	PoEPowerModeDot3AT PoEPowerMode = "802.3at"
	// PoEPowerModeUPoE is the mode the switch calls UPOE.
	PoEPowerModeUPoE PoEPowerMode = "upoe"
)

// PoEPriority says which ports keep their power when the switch runs short of
// it.
//
// Over SNMP a priority is a number, and switches number them differently. One
// that no capture ties to a name is kept as its digits, such as "2".
type PoEPriority string

// The PoE priorities, lowest first.
const (
	// PoEPriorityLow loses its power first. Over SNMP it is the only one that has
	// been seen on a real switch.
	PoEPriorityLow PoEPriority = "low"
	// PoEPriorityMedium comes after low. The GS728TPP has it, but no critical.
	PoEPriorityMedium PoEPriority = "medium"
	// PoEPriorityHigh comes after medium.
	PoEPriorityHigh PoEPriority = "high"
	// PoEPriorityCritical loses its power last.
	PoEPriorityCritical PoEPriority = "critical"
)

// PoELimitType says where the power limit of a PoE port comes from.
type PoELimitType string

// The kinds of power limit.
const (
	// PoELimitTypeNone means there is no limit.
	PoELimitTypeNone PoELimitType = "none"
	// PoELimitTypeClass means the class of the powered device sets it. The web
	// pages carry the word "Dot3AF" for it, but show "Class".
	PoELimitTypeClass PoELimitType = "class"
	// PoELimitTypeUser means PowerLimitMw of [PoEStatus] is the limit.
	PoELimitTypeUser PoELimitType = "user"
)

// PoEDetectionType is how a PoE port looks for a powered device. The words are
// those the web pages carry; what they show is shorter and differs by model.
type PoEDetectionType string

// The ways to look for a powered device.
const (
	// PoEDetectionTypeNone means the port does not look for one.
	PoEDetectionTypeNone PoEDetectionType = "none"
	// PoEDetectionTypeLegacyOnly means devices older than the standard only.
	PoEDetectionTypeLegacyOnly PoEDetectionType = "legacy only"
	// PoEDetectionTypeDot3AF4Point means standard 4-point detection.
	PoEDetectionTypeDot3AF4Point PoEDetectionType = "802.3af 4point only"
	// PoEDetectionTypeDot3AF4PointLegacy means 4-point detection, then legacy.
	PoEDetectionTypeDot3AF4PointLegacy PoEDetectionType = "802.3af 4point and legacy"
	// PoEDetectionTypeDot3AF2Point means standard 2-point detection.
	PoEDetectionTypeDot3AF2Point PoEDetectionType = "802.3af 2point only"
	// PoEDetectionTypeDot3AF2PointLegacy means 2-point detection, then legacy.
	PoEDetectionTypeDot3AF2PointLegacy PoEDetectionType = "802.3af 2point and legacy"
)

// Check returns an error wrapping [ErrConfig] unless p is one of the constants, in any case,
// or "Disable", as the GSM7252PS calls 802.3af. No switch has all of them.
func (p PoEPowerMode) Check() error {
	return checkWord("PoE power mode", p, PoEPowerModeDot3AF, PoEPowerModeLegacy, PoEPowerModePreDot3AT, PoEPowerModeDot3AT, PoEPowerModeUPoE, "Disable")
}

// Check returns an error wrapping [ErrConfig] unless p is one of the constants, in any case,
// or a number, which is a priority without a known name. No switch has all of them.
func (p PoEPriority) Check() error {
	if _, err := strconv.ParseUint(string(p), 10, 31); err == nil {
		return nil
	}
	return checkWord("PoE priority", p, PoEPriorityLow, PoEPriorityMedium, PoEPriorityHigh, PoEPriorityCritical)
}

// Check returns an error wrapping [ErrConfig] unless t is one of the constants, in any case.
func (t PoELimitType) Check() error {
	return checkWord("PoE limit type", t, PoELimitTypeNone, PoELimitTypeClass, PoELimitTypeUser)
}

// Check returns an error wrapping [ErrConfig] unless t is one of the constants, in any case.
// No switch has all of them.
func (t PoEDetectionType) Check() error {
	return checkWord("PoE detection type", t, PoEDetectionTypeNone, PoEDetectionTypeLegacyOnly, PoEDetectionTypeDot3AF4Point,
		PoEDetectionTypeDot3AF4PointLegacy, PoEDetectionTypeDot3AF2Point, PoEDetectionTypeDot3AF2PointLegacy)
}

func checkWord[T ~string](what string, word T, known ...T) error {
	quoted := make([]string, 0, len(known))
	for _, k := range known {
		if strings.EqualFold(string(k), string(word)) {
			return nil
		}
		quoted = append(quoted, fmt.Sprintf("%q", string(k)))
	}
	return fmt.Errorf("unknown %s %q: the known ones are %s; nothing was sent: %w", what, string(word), strings.Join(quoted, ", "), ErrConfig)
}

// PoEConfig is a change to the PoE configuration of a port. A nil field stays as
// it is. The words are those of [PoEStatus], in any case; which of them a switch
// takes depends on the model.
type PoEConfig struct {
	// Priority says how long the port keeps its power in a shortage.
	Priority *PoEPriority
	// PowerMode is the power-up mode.
	PowerMode *PoEPowerMode
	// LimitType says where the port's power limit comes from. With
	// [PoELimitTypeUser] the limit that the switch has stored counts, if
	// PowerLimitMw is nil. If that is not a valid one, the change is refused.
	LimitType *PoELimitType
	// PowerLimitMw is the power limit, in milliwatts. It counts only with the limit
	// type [PoELimitTypeUser], so the port must have that type or be given it.
	PowerLimitMw *int
	// DetectionType is how the port looks for a powered device.
	DetectionType *PoEDetectionType
}

// PoEClass is the IEEE 802.3 class of a powered device.
type PoEClass string

// The classes.
const (
	// PoEClass0 is class 0. The GS728TPP also reports it for an idle port.
	PoEClass0 PoEClass = "0"
	// PoEClass1 is class 1.
	PoEClass1 PoEClass = "1"
	// PoEClass2 is class 2.
	PoEClass2 PoEClass = "2"
	// PoEClass3 is class 3.
	PoEClass3 PoEClass = "3"
	// PoEClass4 is class 4.
	PoEClass4 PoEClass = "4"
	// PoEClassUnknown is a port with no classified device. It is what the switch
	// says, unlike a nil PdClass, which means the backend has no class.
	PoEClassUnknown PoEClass = "unknown"
)

// PoESupplyStatus is the state of a PoE power supply, as RFC 3621 names it.
type PoESupplyStatus string

// The states of a PoE power supply. Only on has been seen on a real switch.
const (
	// PoESupplyOn means the supply is on.
	PoESupplyOn PoESupplyStatus = "on"
	// PoESupplyOff means the supply is off.
	PoESupplyOff PoESupplyStatus = "off"
	// PoESupplyFaulty means the supply is faulty.
	PoESupplyFaulty PoESupplyStatus = "faulty"
)

// PoEBudget is how much PoE power one PSE group can supply, and how much it is
// supplying. A PSE group is one power source with its ports; every switch
// measured has one.
type PoEBudget struct {
	// Group is the number of the group, or of the unit in a stack.
	Group int `json:"group"`
	// NominalMw is the most the group can supply, in milliwatts. It is nil when
	// the switch does not say, as the S3300 over SNMP, or gives a number whose unit is
	// not known; then PowerUnitConfirmed is false.
	NominalMw *int `json:"nominal_mw"`
	// ConsumedMw is what the switch says it is supplying now, in milliwatts. The
	// M4300-16X and GS728TPP count it in whole watts, the others in steps of
	// 100 mW. It is nil together with NominalMw if the unit is not known.
	ConsumedMw *int `json:"consumed_mw"`
	// OperStatus is the state of the power supply.
	OperStatus *PoESupplyStatus `json:"oper_status"`
	// ThresholdPercent is the share of the budget, 1 to 99, above which the
	// switch raises an alarm.
	ThresholdPercent *int `json:"threshold_percent"`
	// PowerUnitConfirmed is false when the switch gives bare numbers. If the powers
	// are there, their unit is inferred, not measured, so both could be wrong by a
	// factor: the GS728TPP. If they are nil, nothing says what the unit is: the
	// M4300-16X over the command line, if it prints them as its manual does.
	PowerUnitConfirmed bool `json:"power_unit_confirmed"`
}
