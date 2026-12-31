package snmp

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

const communityTable = "1.3.6.1.4.1.4526.10.1.2.6.2"

func communityRows() []Row {
	cell := func(tail string) string { return communityTable + ".1." + tail }
	return []Row{
		NewIntRow(cell("1.3"), 3), NewStrRow(cell("2.3"), "test-ro"), NewStrRow(cell("3.3"), "192.0.2.0"),
		NewStrRow(cell("4.3"), "255.255.255.0"), NewIntRow(cell("5.3"), 1), NewIntRow(cell("6.3"), 1),
	}
}

func TestParseCommunities(t *testing.T) {
	list, err := ParseCommunities(communityRows(), communityTable)
	if err != nil || len(list) != 1 {
		t.Fatalf("%v, %v", list, err)
	}
	c := list[0]
	if c.Position != 3 || c.Access != model.SNMPReadOnly || c.AllowFrom != "192.0.2.0/24" || !c.Active() || c.NameLength != 7 || c.Name.Reveal() != "test-ro" {
		t.Errorf("got %+v", c)
	}
	// A name that is not printable is still a name.
	rows := communityRows()
	rows[1] = NewBytesRow(rows[1].OID, []byte{0xc3, 0xab, 't'})
	if list, err = ParseCommunities(rows, communityTable); err != nil || list[0].NameLength != 3 {
		t.Errorf("a name in bytes: %v, %v", list, err)
	}
}

// Whatever does not fit the MIB is an error without the name, and never a guess.
func TestParseCommunitiesRefusesWhatDoesNotFit(t *testing.T) {
	for name, change := range map[string]func(rows []Row) []Row{
		"no name":           func(r []Row) []Row { return slices.Delete(r, 1, 2) },
		"empty name":        func(r []Row) []Row { r[1].Value = ""; return r },
		"number for a name": func(r []Row) []Row { r[1].Value = int64(5); return r },
		"no address":        func(r []Row) []Row { return slices.Delete(r, 2, 3) },
		"text for a mask":   func(r []Row) []Row { r[3].Value = "test-ro"; return r },
		"no access":         func(r []Row) []Row { return slices.Delete(r, 4, 5) },
		"unknown access":    func(r []Row) []Row { r[4].Value = int64(3); return r },
		"unknown status":    func(r []Row) []Row { r[5].Value = int64(4); return r },
		"another index":     func(r []Row) []Row { r[0].Value = int64(4); return r },
		"longer index":      func(r []Row) []Row { r[2].OID += ".1"; return r },
		"another table":     func(r []Row) []Row { r[2].OID = "1.3.6.1.4.1.4526.10.1.2.6.4.1.3.3"; return r },
		"not a number":      func(r []Row) []Row { r[2].OID = communityTable + ".1.x.3"; return r },
		"text for access":   func(r []Row) []Row { r[4].Value = "test-ro"; return r },
		"bytes for status":  func(r []Row) []Row { r[5].Value = []byte("test-ro"); return r },
		"a name as index":   func(r []Row) []Row { r[1].OID = communityTable + ".1.2" + nameIndex; return r },
	} {
		_, err := ParseCommunities(change(communityRows()), communityTable)
		if !errors.Is(err, model.ErrSNMP) {
			t.Errorf("%s: %v", name, err)
		}
		withoutName(t, name, err)
	}
	// What is no name is said.
	rows := communityRows()
	rows[4].Value = int64(7)
	if _, err := ParseCommunities(rows, communityTable); err == nil || !strings.Contains(err.Error(), "the access of position 3 is unknown: 7") {
		t.Errorf("unknown access: %v", err)
	}
	rows[1].OID = communityTable + ".1.2" + nameIndex
	if _, err := ParseCommunities(rows, communityTable); err == nil || !strings.Contains(err.Error(), "column 2 has an index of 8 parts") {
		t.Errorf("a name as index: %v", err)
	}
}

// nameIndex is test-ro as an index of a table: its length and its bytes.
const nameIndex = ".7.116.101.115.116.45.114.111"

func withoutName(t *testing.T, what string, err error) {
	t.Helper()
	for _, form := range []string{"test-ro", "116.101", "116 101", "746573"} {
		if err != nil && strings.Contains(err.Error(), form) {
			t.Errorf("%s: the error shows a name: %v", what, err)
		}
	}
}

// accessClient answers walks from memory.
type accessClient struct {
	Client
	walks map[string][]Row
	errs  map[string]error
}

func (c accessClient) Walk(_ context.Context, oid string) ([]Row, error) {
	return c.walks[oid], c.errs[oid]
}
func (c accessClient) UsesCommunity(name model.SNMPCommunityName) bool {
	return name.Reveal() == "test-ro"
}

func TestGetSNMPAccessWithRefusedUsers(t *testing.T) {
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	read := func(table, users error) (model.SNMPAccess, error) {
		r, err := NewReader(accessClient{
			walks: map[string][]Row{communityTable: communityRows()},
			errs:  map[string]error{communityTable: table, UsmUserAuthProtocol: users},
		}, m)
		if err != nil {
			t.Fatal(err)
		}
		return r.GetSNMPAccess(t.Context())
	}
	got, err := read(nil, refusedError{errSNMP("no access")})
	if err != nil || len(got.Communities) != 1 || got.Users != nil || !got.UsersRefused || len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "refused to show the SNMPv3 users") {
		t.Errorf("users refused: %+v, %v", got, err)
	}
	if got, err = read(nil, nil); err != nil || got.UsersRefused || len(got.Warnings) != 0 {
		t.Errorf("no users: %+v, %v", got, err)
	}
	if _, err = read(nil, errSNMP("no answer")); !errors.Is(err, model.ErrSNMP) {
		t.Errorf("another failure of the users: %v", err)
	}
	if _, err = read(refusedError{errSNMP("no access")}, nil); !errors.Is(err, model.ErrSNMP) {
		t.Errorf("communities refused: %v", err)
	}
	// The client puts the OID of a bad row in its error.
	_, err = read(errOID(communityTable+".1.2"+nameIndex, "OID not increasing"), nil)
	if !errors.Is(err, model.ErrSNMP) {
		t.Errorf("a bad row: %v", err)
	}
	withoutName(t, "a bad row", err)
	if _, err = read(errSNMP("WALK %s on 192.0.2.1: no answer", communityTable), nil); err == nil || !strings.Contains(err.Error(), "no answer") {
		t.Errorf("the client's own error: %v", err)
	}
}

func TestParseSNMPv3Users(t *testing.T) {
	user := func(name string, auth, priv string) []Row {
		index := ".5.1.2.3.4.5.1." + name
		return []Row{NewStrRow(UsmUserSecurityName+index, "test-"+name), NewStrRow(UsmUserAuthProtocol+index, auth), NewStrRow(UsmUserPrivProtocol+index, priv)}
	}
	const auth, priv = "1.3.6.1.6.3.10.1.1.", "1.3.6.1.6.3.10.1.2."
	var names, auths, privs []Row
	for _, rows := range [][]Row{user("1", auth+"1", priv+"1"), user("2", "."+auth+"3", priv+"1"), user("3", auth+"7", priv+"4"), user("4", "1.2.3", priv+"2")} {
		names, auths, privs = append(names, rows[0]), append(auths, rows[1]), append(privs, rows[2])
	}
	got, err := ParseSNMPv3Users(names, auths, privs)
	want := []model.SNMPv3User{
		{Name: "test-1", Authentication: "none", Encryption: "none", Level: "noAuthNoPriv"},
		{Name: "test-2", Authentication: "HMAC-SHA-96", Encryption: "none", Level: "authNoPriv"},
		{Name: "test-3", Authentication: "HMAC-SHA-512", Encryption: "AES-128", Level: "authPriv"},
		{Name: "test-4", Authentication: "1.2.3", Encryption: "DES", Level: "authPriv"},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
	if _, err := ParseSNMPv3Users(names, auths[1:], privs); !errors.Is(err, model.ErrSNMP) {
		t.Errorf("a user without its authentication: %v", err)
	}
	if got, err := ParseSNMPv3Users(nil, nil, nil); got != nil || err != nil {
		t.Errorf("no users: %v, %v", got, err)
	}
}
