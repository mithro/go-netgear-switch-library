package fmtx

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"unicode/utf8"

	"github.com/mithro/go-netgear-switch-library/model"
)

// NamedCommunity is a community together with its name, which is a secret.
type NamedCommunity struct {
	model.SNMPCommunity
	// Name is the secret itself, or nil if it is not UTF-8, which JSON cannot hold.
	Name *string `json:"name"`
	// NameHex is then its bytes.
	NameHex string `json:"name_hex,omitempty"`
}

func namedCommunity(c model.SNMPCommunity) NamedCommunity {
	name := c.Name.Reveal()
	if !utf8.ValidString(name) {
		return NamedCommunity{SNMPCommunity: c, NameHex: hex.EncodeToString([]byte(name))}
	}
	return NamedCommunity{SNMPCommunity: c, Name: &name}
}

// NamedSNMPAccess is model.SNMPAccess with the names of the communities.
type NamedSNMPAccess struct {
	// Communities are those of model.SNMPAccess, with their names.
	Communities []NamedCommunity `json:"communities"`
	// Users is as in model.SNMPAccess.
	Users []model.SNMPv3User `json:"users"`
	// UsersRefused is as in model.SNMPAccess.
	UsersRefused bool `json:"users_refused"`
	// UsersNotRead is as in model.SNMPAccess.
	UsersNotRead bool `json:"users_not_read"`
	// Warnings is as in model.SNMPAccess.
	Warnings []string `json:"warnings"`
}

// WithNames gives away the names in a. Use it only if the user asked for them.
func WithNames(a model.SNMPAccess) NamedSNMPAccess {
	out := NamedSNMPAccess{Communities: []NamedCommunity{}, Users: a.Users, UsersRefused: a.UsersRefused, UsersNotRead: a.UsersNotRead, Warnings: a.Warnings}
	for _, c := range a.Communities {
		out.Communities = append(out.Communities, namedCommunity(c))
	}
	return out
}

// SNMPAccessText returns a as text for people, without the names of the communities.
func SNMPAccessText(a model.SNMPAccess) string {
	return accessText(a, nil)
}

// NamedSNMPAccessText is SNMPAccessText with the names.
func NamedSNMPAccessText(a NamedSNMPAccess) string {
	plain, names := model.SNMPAccess{Users: a.Users, UsersRefused: a.UsersRefused, UsersNotRead: a.UsersNotRead, Warnings: a.Warnings}, []string{}
	for _, c := range a.Communities {
		plain.Communities = append(plain.Communities, c.SNMPCommunity)
		names = append(names, strconv.Quote(c.SNMPCommunity.Name.Reveal())) // bytes as \xff
	}
	return accessText(plain, names)
}

func accessText(a model.SNMPAccess, names []string) string {
	headers := []string{"position", "access", "allowed from", "state", "name length", "this connection"}
	if names != nil {
		headers = append(headers, "name")
	}
	rows := make([][]string, len(a.Communities))
	for i, c := range a.Communities {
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
	switch {
	case a.UsersRefused:
		lines = append(lines, "SNMPv3 users: not known, since the switch refused to show them")
	case a.UsersNotRead:
		lines = append(lines, "SNMPv3 users: not known, since this library reads them over SNMP only")
	case len(a.Users) == 0:
		lines = append(lines, "SNMPv3 users: the switch listed none")
	default:
		rows = make([][]string, len(a.Users))
		for i, u := range a.Users {
			rows[i] = []string{u.Name, u.Authentication, u.Encryption, u.Level}
		}
		lines = append(lines, "SNMPv3 users:", table([]string{"user", "authentication", "encryption", "level"}, rows))
	}
	return withWarnings(lines, a.Warnings)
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
