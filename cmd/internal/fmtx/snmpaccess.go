package fmtx

import (
	"fmt"
	"strconv"

	"github.com/mithro/go-netgear-switch-library/model"
)

// NamedCommunity is a community together with its name, which is a secret.
type NamedCommunity struct {
	model.SNMPCommunity
	// Name is the secret itself.
	Name string `json:"name"`
}

// NamedSNMPAccess is model.SNMPAccess with the names of the communities.
type NamedSNMPAccess struct {
	// Communities are those of model.SNMPAccess, with their names.
	Communities []NamedCommunity `json:"communities"`
	// Users is as in model.SNMPAccess.
	Users []model.SNMPv3User `json:"users"`
	// Warnings is as in model.SNMPAccess.
	Warnings []string `json:"warnings"`
}

// WithNames gives away the names in a. Use it only if the user asked for them.
func WithNames(a model.SNMPAccess) NamedSNMPAccess {
	out := NamedSNMPAccess{Communities: []NamedCommunity{}, Users: a.Users, Warnings: a.Warnings}
	for _, c := range a.Communities {
		out.Communities = append(out.Communities, NamedCommunity{c, c.Name.Reveal()})
	}
	return out
}

// SNMPAccessText returns a as text for people, without the names of the communities.
func SNMPAccessText(a model.SNMPAccess) string {
	return accessText(a.Communities, nil, a.Users, a.Warnings)
}

// NamedSNMPAccessText is SNMPAccessText with the names.
func NamedSNMPAccessText(a NamedSNMPAccess) string {
	list, names := []model.SNMPCommunity{}, []string{}
	for _, c := range a.Communities {
		list, names = append(list, c.SNMPCommunity), append(names, strconv.Quote(c.Name))
	}
	return accessText(list, names, a.Users, a.Warnings)
}

func accessText(list []model.SNMPCommunity, names []string, users []model.SNMPv3User, warnings []string) string {
	headers := []string{"position", "access", "allowed from", "state", "name length", "this connection"}
	if names != nil {
		headers = append(headers, "name")
	}
	rows := make([][]string, len(list))
	for i, c := range list {
		from := c.AllowFrom
		if from == model.AnySNMPAddress {
			from = "any address"
		}
		mine := "unknown"
		if c.ThisConnection != nil {
			mine = pyBool(*c.ThisConnection)
		}
		rows[i] = []string{strconv.Itoa(c.Position), string(c.Access), from, string(c.State), strconv.Itoa(c.NameLength), mine}
		if names != nil {
			rows[i] = append(rows[i], names[i])
		}
	}
	lines := []string{"communities:", table(headers, rows)}
	if len(users) == 0 {
		lines = append(lines, "SNMPv3 users: the switch listed none")
	} else {
		rows = make([][]string, len(users))
		for i, u := range users {
			rows[i] = []string{u.Name, u.Authentication, u.Encryption, u.Level}
		}
		lines = append(lines, "SNMPv3 users:", table([]string{"user", "authentication", "encryption", "level"}, rows))
	}
	return withWarnings(lines, warnings)
}

// SNMPCommunityText returns r as text for people: what happened, then the warnings.
func SNMPCommunityText(r model.SNMPCommunityResult) string {
	line := ""
	switch {
	case !r.Changed:
		line = fmt.Sprintf("ok: %s was so already; nothing was sent", r.After)
	case r.Before == nil:
		line = fmt.Sprintf("ok: added %s", r.After)
	case r.After == nil:
		line = fmt.Sprintf("ok: removed %s", r.Before)
	default:
		line = fmt.Sprintf("ok: changed %s\nnow it is %s", r.Before, r.After)
	}
	return withWarnings([]string{line}, r.Warnings)
}
