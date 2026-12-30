package webui

import (
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// What the port pages say beside the link. In all of these a text that is missing
// or not known gives nil, as on the command line.

// textDuplex is the duplex that a speed names, such as "10G Full" or "100 Mbps
// Full Duplex". Not every page names it: a GSM7252PS says "1000 Mbps".
func textDuplex(text string) *bool {
	for _, word := range strings.Fields(strings.ToLower(text)) {
		switch word {
		case "full":
			return model.Ptr(true)
		case "half":
			return model.Ptr(false)
		}
	}
	return nil
}

// textSpeedSetting is what a port is set to: "Auto", or a speed and a duplex, such
// as "10G Full".
func textSpeedSetting(text string) *model.PortSpeed {
	if strings.EqualFold(strings.TrimSpace(text), "auto") {
		return model.Ptr(model.AutoPortSpeed())
	}
	mbps, ok := speedTextToMbps(text)
	duplex := textDuplex(text)
	if !ok || duplex == nil {
		return nil
	}
	return model.Ptr(model.ForcedPortSpeed(mbps, *duplex))
}

// columnsSpeedSetting is textSpeedSetting for a page with a column for each, and one for
// auto-negotiation. In every capture a port that negotiates has Enable, Auto and Auto,
// and one with a fixed speed Disable beside it. Anything else is not known: a speed
// beside Enable may be a list of what to negotiate.
func columnsSpeedSetting(autoneg, speed, duplex string) *model.PortSpeed {
	speed, duplex = strings.TrimSpace(speed), strings.TrimSpace(duplex)
	auto := strings.EqualFold(speed, "auto") && strings.EqualFold(duplex, "auto")
	switch strings.ToLower(strings.TrimSpace(autoneg)) {
	case "enable":
		if auto {
			return model.Ptr(model.AutoPortSpeed())
		}
		return nil
	case "disable":
	default:
		return nil
	}
	// The manuals list "100" and "10G".
	if _, err := strconv.Atoi(speed); err == nil {
		speed += "M"
	}
	return textSpeedSetting(speed + " " + duplex)
}

// textFlowControl reads the cell with the flow control setting. An M4300 offers
// Disable, Symmetric and Asymmetric, by the list in its page; the others say Enable.
// Only Disable was ever measured on a managed switch, and Enable on a GS110EMX.
func textFlowControl(text string) *bool {
	switch strings.ToLower(strings.TrimSpace(text)) {
	case "enable", "symmetric", "asymmetric":
		return model.Ptr(true)
	case "disable":
		return model.Ptr(false)
	}
	return nil
}
