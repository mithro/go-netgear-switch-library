package fastpath

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The sample in the manual of IBM's CN1610, SC27-6292-00, page 75.
const manualCommunities = `SNMP Community Name Client IP Address Client IP Mask    Access Mode Status
------------------- ----------------- ----------------- ----------- -------
public              0.0.0.0           0.0.0.0           Read Only   Enable
private             0.0.0.0           0.0.0.0           Read/Write Enable
netapp              0.0.0.0           0.0.0.0           Read Only   Enable`

const communityRow = "%-19s %-17s %-17s %s"

func communityTable(rows ...string) string {
	return strings.Join(append(strings.Split(manualCommunities, "\n")[:2], rows...), "\n")
}

func TestParseTheCommunitiesOfTheManual(t *testing.T) {
	for _, text := range []string{manualCommunities, "\r\n" + strings.ReplaceAll(manualCommunities, "\n", "  \r\n") + "\r\n\r\n"} {
		list, _, err := parseSNMPCommunities(text)
		if err != nil || len(list) != 3 {
			t.Fatalf("%v, %v", list, err)
		}
		for i, want := range []struct {
			name   string
			access model.SNMPAccessMode
		}{{"public", model.SNMPReadOnly}, {"private", model.SNMPReadWrite}, {"netapp", model.SNMPReadOnly}} {
			c := list[i]
			if c.Name.Reveal() != want.name || c.NameLength != len(want.name) || c.Position != i+1 || c.Access != want.access || !c.Active() ||
				c.AllowFrom != model.AnySNMPAddress || c.ThisConnection == nil || *c.ThisConnection {
				t.Errorf("%d: %+v", i, c)
			}
		}
	}
	list, _, err := parseSNMPCommunities(communityTable(fmt.Sprintf(communityRow, "Test-Name.16_chr", "192.0.2.0", "255.255.255.0", "Read/Write  Disable"),
		fmt.Sprintf(communityRow, "two words", "192.0.2.7", "255.255.255.255", "Read Only   Enable")))
	if err != nil || len(list) != 2 || list[0].State != model.SNMPCommunityNotInService || list[0].AllowFrom != "192.0.2.0/24" || list[0].Access != model.SNMPReadWrite ||
		list[1].Name.Reveal() != "two words" || list[1].AllowFrom != "192.0.2.7" {
		t.Errorf("%v, %v", list, err)
	}
	if list, _, err = parseSNMPCommunities(communityTable()); err != nil || list == nil || len(list) != 0 {
		t.Errorf("only the head: %v, %v", list, err)
	}
}

// Whatever else the switch prints is an error, without the names in it.
func TestOtherCommunityTablesAreErrors(t *testing.T) {
	row := func(name, address, mask, rest string) string {
		return fmt.Sprintf(communityRow, name, address, mask, rest)
	}
	good := row("test-one", "0.0.0.0", "0.0.0.0", "Read Only   Enable")
	for text, says := range map[string]string{
		"": "does not start with the columns",
		"% Invalid input detected at '^' marker.": `"Invalid input"`,
		"test-one": "does not start with the columns",
		good:       "does not start with the columns",
		strings.Split(manualCommunities, "\n")[0]:                                             "does not start with the columns",
		strings.Replace(communityTable(good), "Status", "State", 1):                           "does not start with the columns",
		strings.Replace(communityTable(good), "- -", "---", 1):                                "five columns",
		communityTable(good, "", good):                                                        "line 2 is no name",
		communityTable(good, "test-one"):                                                      "line 2 is no name",
		communityTable(row("test-one", "any", "any", "Read Only Enable")):                     "line 1 is no name",
		communityTable(row("test-one", "192.0.2.300", "0.0.0.0", "Read Only Enable")):         "address or the mask in line 1",
		communityTable(row("test-one", "0.0.0.0", "0.0.0.0", "")):                             "line 1 is no name",
		communityTable(row("test-one-is-too-long", "0.0.0.0", "0.0.0.0", "Read Only Enable")): "20 characters",
		communityTable("test-one x 0.0.0.0 0.0.0.0 Read Only Enable"):                         "where the name in line 1 ends",
	} {
		list, _, err := parseSNMPCommunities(text)
		if list != nil || !errors.Is(err, ErrCliCommandRejected) || !strings.Contains(err.Error(), says) || strings.Contains(err.Error(), "test-one") {
			t.Errorf("%q: %v, %v; want %q", text, list, err, says)
		}
	}
}

// A word that is not known makes the access or the state "not known", and never a guess.
func TestUnknownWordsInTheCommunityTable(t *testing.T) {
	const ro, rw, no, off = model.SNMPReadOnly, model.SNMPReadWrite, model.SNMPAccessNotKnown, model.SNMPCommunityNotKnown
	for words, want := range map[string]struct {
		access model.SNMPAccessMode
		state  model.SNMPCommunityState
	}{
		"Read Only   Disabled": {ro, off}, "Read/Write Enabled": {rw, off}, "Read Only": {ro, off}, "Read/WriteEnable": {no, off},
		"Super Enable": {no, off}, "Read/Write Enable More": {no, off}, "Read Only Not Enable": {no, off}, "read only Enable": {no, off},
		"Read/Write Enable": {rw, model.SNMPCommunityActive}, "Read Only Disable": {ro, model.SNMPCommunityNotInService},
	} {
		list, unknown, err := parseSNMPCommunities(communityTable(fmt.Sprintf(communityRow, "test-one", "0.0.0.0", "0.0.0.0", words)))
		if err != nil || len(list) != 1 || list[0].Access != want.access || list[0].State != want.state || (unknown[1] == strings.Join(strings.Fields(words), " ")) == list[0].Known() {
			t.Errorf("%q: %v, %v, %v", words, list, unknown, err)
		}
	}
}

// communitySwitch is a command line with communities, as Session. fail says what a
// command gets instead of its answer, and whether it is carried out.
type communitySwitch struct {
	scriptedSession
	carrier model.Backend
	list    []model.SNMPCommunity
	fresh   model.SNMPCommunity // what a new one has
	masked  bool
	fail    func(command string) (carriedOut bool, out string, err error)
	config  bool
	renewed int
	log     string // "show logging buffered"
	off     string // in place of "Disable"
	table   func(string) string
	ends    bool   // with the context
	during  func() // runs in each command that changes something
}

func (s *communitySwitch) CarriedBy() model.Backend { return s.carrier }
func (s *communitySwitch) Renew(error)              { s.renewed++ }

func (s *communitySwitch) Run(ctx context.Context, command string) (string, error) {
	if s.ends && ctx.Err() != nil {
		return "", fmt.Errorf("%w: %w", ErrNotSent, ctx.Err())
	}
	s.calls = append(s.calls, command)
	if s.fail != nil {
		if do, out, err := s.fail(command); out != "" || err != nil {
			if do {
				s.do(command)
			}
			return out, err
		}
	}
	return s.do(command), nil
}

func (s *communitySwitch) do(command string) string {
	const invalid = "% Invalid input detected at '^' marker."
	switch command {
	case "configure":
		s.config = true
		return ""
	case "exit":
		s.config = false
		return ""
	case "show logging buffered":
		return s.log
	case "show hosts":
		return "Host name... x"
	case "show snmpcommunity":
		var rows []string
		for _, c := range s.list {
			name, access, status := c.Name.Reveal(), "Read Only  ", " Enable"
			if s.masked {
				name = "********"
			}
			if c.Access == model.SNMPReadWrite {
				access = "Read/Write"
			}
			if !c.Active() {
				status = " " + cmp.Or(s.off, "Disable")
			}
			rows = append(rows, fmt.Sprintf(communityRow, name, c.Address, c.Mask, access+status))
		}
		if s.table != nil {
			return s.table(communityTable(rows...))
		}
		return communityTable(rows...)
	}
	if s.during != nil {
		defer s.during()
	}
	no, rest := strings.HasPrefix(command, "no "), strings.TrimPrefix(command, "no ")
	words := strings.Fields(strings.TrimPrefix(rest, "snmp-server community "))
	if !s.config || !strings.HasPrefix(rest, "snmp-server community ") || len(words) == 0 {
		return invalid
	}
	name := model.NewSNMPCommunityName(words[len(words)-1])
	at := slices.IndexFunc(s.list, func(c model.SNMPCommunity) bool { return c.Name.Is(name) })
	if len(words) == 1 && !no {
		if at < 0 {
			c := s.fresh
			c.Name = name
			s.list = append(s.list, c)
		}
		return ""
	}
	if at < 0 {
		return invalid
	}
	c := &s.list[at]
	switch {
	case len(words) == 1:
		s.list = slices.Delete(s.list, at, at+1)
	case words[0] == "mode" && no:
		c.State = model.SNMPCommunityNotInService
	case words[0] == "mode":
		c.State = model.SNMPCommunityActive
	case words[0] == "ro":
		c.Access = model.SNMPReadOnly
	case words[0] == "rw":
		c.Access = model.SNMPReadWrite
	case words[0] == "ipaddr":
		c.Address = netip.MustParseAddr(words[1]).String()
	case words[0] == "ipmask":
		c.Mask = netip.MustParseAddr(words[1]).String()
	default:
		return invalid
	}
	return ""
}

// changes are the commands that change a community.
func (s *communitySwitch) changes() []string {
	return slices.DeleteFunc(slices.Clone(s.calls), func(c string) bool { return !strings.Contains(c, "snmp-server") })
}

func community(name string, access model.SNMPAccessMode, address, mask string) model.SNMPCommunity {
	return model.SNMPCommunity{Name: model.NewSNMPCommunityName(name), Access: access, Address: address, Mask: mask, State: model.SNMPCommunityActive}
}

func newCommunitySwitch(t *testing.T, options ...WriterOption) (*communitySwitch, *Writer) {
	t.Helper()
	s := &communitySwitch{carrier: model.BackendSSH, fresh: community("", model.SNMPReadOnly, "0.0.0.0", "0.0.0.0"),
		list: []model.SNMPCommunity{community("test-ro", model.SNMPReadOnly, "0.0.0.0", "0.0.0.0"), community("test-rw", model.SNMPReadWrite, "0.0.0.0", "0.0.0.0")}}
	m, err := model.GetModel("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewWriter(s, m, options...)
	if err != nil {
		t.Fatal(err)
	}
	return s, w
}

// noNames fails if err shows a name in any way that fmt or package errors has.
func noNames(t *testing.T, err error) {
	t.Helper()
	for e := err; e != nil; e = errors.Unwrap(e) {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if text := fmt.Sprintf(format, e); strings.Contains(text, "test-") {
				t.Errorf("a name is in %s", text)
			}
		}
	}
	var leak *leakyError
	if errors.As(err, &leak) {
		t.Error("the error of the session can be had")
	}
}

type leakyError struct{ text string }

func (e *leakyError) Error() string        { return e.text }
func (e *leakyError) Is(target error) bool { return target == ErrCliTransport }

var (
	newName  = model.NewSNMPCommunityName("test-new")
	readNet  = model.SNMPCommunitySettings{Access: model.SNMPReadOnly, AllowFrom: "192.0.2.0/24"}
	writeNet = model.SNMPCommunitySettings{Access: model.SNMPReadWrite, AllowFrom: "192.0.2.0/24"}
	first    = model.SNMPCommunityRef{Position: model.Ptr(1)}
	second   = model.SNMPCommunityRef{Position: model.Ptr(2)}
)

// The commands, in an order that never has a community in service half changed.
func TestCommunityCommands(t *testing.T) {
	ctx := context.Background()
	s, w := newCommunitySwitch(t)
	got, err := w.AddSNMPCommunity(ctx, newName, writeNet, false)
	if err != nil || got.Before != nil || got.After.Position != 3 || got.After.Access != model.SNMPReadWrite || got.After.AllowFrom != "192.0.2.0/24" || !got.Changed {
		t.Fatalf("%v, %v", got, err)
	}
	for _, says := range []string{"in its log", "not saved", "nobody has tried", "could not before"} {
		if !strings.Contains(strings.Join(got.Warnings, "\n"), says) {
			t.Errorf("no warning with %q: %q", says, got.Warnings)
		}
	}
	want := []string{"snmp-server community test-new", "no snmp-server community mode test-new", "snmp-server community ipaddr 192.0.2.0 test-new",
		"snmp-server community ipmask 255.255.255.0 test-new", "snmp-server community rw test-new", "snmp-server community mode test-new"}
	if !slices.Equal(s.changes(), want) || s.config {
		t.Errorf("%q", s.changes())
	}

	s.calls = nil
	if got, err = w.ChangeSNMPCommunity(ctx, model.SNMPCommunityRef{Name: newName}, model.SNMPCommunitySettings{Access: model.SNMPReadOnly}, false); err != nil || got.After.Access != model.SNMPReadOnly {
		t.Errorf("%v, %v", got, err)
	}
	if want := []string{"no snmp-server community mode test-new", "snmp-server community ro test-new", "snmp-server community mode test-new"}; !slices.Equal(s.changes(), want) {
		t.Errorf("%q", s.changes())
	}

	s.calls = nil
	if got, err = w.ChangeSNMPCommunity(ctx, first, model.SNMPCommunitySettings{Access: model.SNMPReadOnly}, false); err != nil || got.Changed || len(s.changes()) != 0 {
		t.Errorf("already so: %v, %v, %q", got, err, s.changes())
	}
	if got, err = w.RemoveSNMPCommunity(ctx, first, false); err != nil || got.After != nil || got.Before.Name.Reveal() != "test-ro" || !slices.Equal(s.changes(), []string{"no snmp-server community test-ro"}) {
		t.Errorf("%v, %v, %q", got, err, s.changes())
	}
	if strings.Contains(strings.Join(got.Warnings, "\n"), "rest of the list") {
		t.Errorf("moving up counts as a change: %q", got.Warnings)
	}

	// A new one is always taken out of service, in the same visit to configuration mode, also
	// if the switch made it as wanted or inactive.
	s, w = newCommunitySwitch(t)
	if _, err = w.AddSNMPCommunity(ctx, newName, model.SNMPCommunitySettings{Access: model.SNMPReadOnly, AllowFrom: "any"}, false); err != nil ||
		!slices.Equal(s.changes(), []string{"snmp-server community test-new", "no snmp-server community mode test-new", "snmp-server community mode test-new"}) ||
		!slices.Equal(s.calls[:5], []string{"show hosts", "show snmpcommunity", "configure", s.changes()[0], s.changes()[1]}) {
		t.Errorf("%v, %q", err, s.calls)
	}
	s, w = newCommunitySwitch(t)
	s.fresh.State = model.SNMPCommunityNotInService
	if _, err = w.AddSNMPCommunity(ctx, newName, readNet, false); err != nil || !s.list[2].Active() {
		t.Errorf("%v, %q", err, s.changes())
	}
	s, w = newCommunitySwitch(t)
	s.carrier = model.BackendTelnet
	if got, err = w.AddSNMPCommunity(ctx, newName, readNet, false); err != nil || !strings.Contains(strings.Join(got.Warnings, "\n"), "as telnet has none") {
		t.Errorf("telnet: %q, %v", got.Warnings, err)
	}
	if access, err := w.reader.GetSNMPAccess(ctx); err != nil || !access.UsersNotRead || access.Users != nil || !strings.Contains(strings.Join(access.Warnings, "\n"), "as telnet has none") {
		t.Errorf("telnet: %v, %v", access, err)
	}
}

// Nothing is sent for these.
func TestCommunityRefusals(t *testing.T) {
	ctx := context.Background()
	add := func(name string) func(*Writer) error {
		return func(w *Writer) error {
			_, err := w.AddSNMPCommunity(ctx, model.NewSNMPCommunityName(name), readNet, true)
			return err
		}
	}
	change := func(ref model.SNMPCommunityRef, settings model.SNMPCommunitySettings) func(*Writer) error {
		return func(w *Writer) error { _, err := w.ChangeSNMPCommunity(ctx, ref, settings, false); return err }
	}
	remove := func(ref model.SNMPCommunityRef) func(*Writer) error {
		return func(w *Writer) error { _, err := w.RemoveSNMPCommunity(ctx, ref, false); return err }
	}
	rename := func(name string) func(*communitySwitch) {
		return func(s *communitySwitch) { s.list[0].Name = model.NewSNMPCommunityName(name) }
	}
	fill := func(s *communitySwitch) {
		for i := range 4 {
			s.list = append(s.list, community(fmt.Sprint("test-", i), model.SNMPReadOnly, "0.0.0.0", "0.0.0.0"))
		}
	}
	mask := func(s *communitySwitch) { s.masked = true }
	broken := func(s *communitySwitch) {
		s.fail = func(command string) (bool, string, error) {
			if command == "show snmpcommunity" {
				return false, "", &leakyError{"test-ro came"}
			}
			return false, "", nil
		}
	}
	for name, tc := range map[string]struct {
		prepare func(*communitySwitch)
		call    func(*Writer) error
		is      error
		says    string
	}{
		"a space":          {nil, add("test- one"), model.ErrConfig, "character other than"},
		"a question mark":  {nil, add("test-?"), model.ErrConfig, "character other than"},
		"a quote":          {nil, add(`test-"`), model.ErrConfig, "character other than"},
		"no name":          {nil, add(""), model.ErrConfig, ""},
		"17 characters":    {nil, add("test-012345678901"), model.ErrConfig, "17"},
		"a word":           {nil, add("RO"), model.ErrConfig, "could take it"},
		"a part of a word": {nil, add("ip"), model.ErrConfig, "could take it"},
		"su":               {nil, add("su"), model.ErrConfig, "could take it"},
		"s":                {nil, add("s"), model.ErrConfig, "could take it"},
		"view":             {nil, add("View"), model.ErrConfig, "could take it"},
		"ipaddress":        {nil, add("ipaddress"), model.ErrConfig, "could take it"},
		"no":               {nil, add("no"), model.ErrConfig, "could take it"},
		"unknown words":    {func(s *communitySwitch) { s.list[0].State, s.off = model.SNMPCommunityNotInService, "Off" }, change(first, readNet), ErrNothingChanged, `"Read Only Off"`},
		"another access": {nil, remove(model.SNMPCommunityRef{Position: model.Ptr(1), Expect: model.SNMPCommunityExpectation{Access: model.SNMPReadWrite}}),
			model.ErrConfig, "not what was expected"},
		"another address": {nil, remove(model.SNMPCommunityRef{Position: model.Ptr(1), Expect: model.SNMPCommunityExpectation{AllowFrom: "192.0.2.1"}}),
			model.ErrConfig, "not what was expected"},
		"another length": {nil, change(model.SNMPCommunityRef{Position: model.Ptr(1), Expect: model.SNMPCommunityExpectation{NameLength: model.Ptr(8)}}, readNet),
			model.ErrConfig, "not what was expected"},
		"another list":        {nil, remove(model.SNMPCommunityRef{Position: model.Ptr(1), Listed: []model.SNMPCommunity{}}), model.ErrConfig, "not the one from which"},
		"there already":       {nil, add("test-ro"), model.ErrConfig, "at position 1"},
		"a seventh":           {fill, add("test-new"), model.ErrConfig, "allows 6"},
		"add to stars":        {mask, add("test-new"), ErrNothingChanged, "could not be found again"},
		"change stars":        {mask, change(first, readNet), nil, ""},
		"one of stars":        {func(s *communitySwitch) { s.masked, s.list = true, s.list[:1] }, change(first, readNet), ErrNothingChanged, "needs the one of position 1"},
		"no list":             {broken, add("test-new"), ErrNothingChanged, "connection failed"},
		"no list, remove":     {broken, remove(first), ErrNothingChanged, "connection failed"},
		"no position":         {nil, remove(model.SNMPCommunityRef{Position: model.Ptr(9)}), nil, "position 9"},
		"another's odd name":  {rename("test one"), change(first, readNet), model.ErrConfig, "character other than"},
		"another's keyword":   {rename("mode"), remove(first), model.ErrConfig, "could take it"},
		"the last writer":     {nil, remove(second), model.ErrLockOut, "last one with write access"},
		"less for the writer": {nil, change(second, writeNet), model.ErrLockOut, "last one with write access"},
		"nothing to change":   {nil, change(first, model.SNMPCommunitySettings{}), model.ErrConfig, "nothing to change"},
		"more access": {nil, change(first, model.SNMPCommunitySettings{Access: model.SNMPReadWrite, RefuseMore: true}), model.ErrMoreAccess,
			"would make it read-write"},
	} {
		t.Run(name, func(t *testing.T) {
			s, w := newCommunitySwitch(t)
			if tc.prepare != nil {
				tc.prepare(s)
			}
			err := tc.call(w)
			if err == nil || tc.is != nil && !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.says) || len(s.changes()) != 0 || slices.Contains(s.calls, "configure") {
				t.Errorf("%v, sent %q", err, s.calls)
			}
			noNames(t, err)
		})
	}
	// Force lifts the lock-out, as the command line does not depend on SNMP.
	s, w := newCommunitySwitch(t)
	if _, err := w.RemoveSNMPCommunity(ctx, second, true); err != nil || len(s.list) != 1 {
		t.Errorf("force: %v", err)
	}
}

func TestCommunityThatTheProgramUses(t *testing.T) {
	ctx := context.Background()
	for says, uses := range map[string]*bool{"this program itself uses it over SNMP": model.Ptr(true), "it is not known whether this program": nil, "": model.Ptr(false)} {
		s, w := newCommunitySwitch(t, WithSNMPCommunityUse(func(model.SNMPCommunityName) *bool { return uses }))
		_, err := w.RemoveSNMPCommunity(ctx, first, false)
		if says == "" {
			if err != nil {
				t.Error(err)
			}
			continue
		}
		if !errors.Is(err, model.ErrLockOut) || !strings.Contains(err.Error(), says) || len(s.changes()) != 0 {
			t.Errorf("%v", err)
		}
		if _, err = w.ChangeSNMPCommunity(ctx, first, readNet, true); err != nil {
			t.Errorf("force: %v", err)
		}
	}
}

// Each command of an addition fails in each way. None is sent twice, none follows, and the
// error says what the switch has.
func TestCommunityStepsThatFail(t *testing.T) {
	ctx := context.Background()
	commands := []string{"configure", "snmp-server community test-new", "no snmp-server community mode test-new", "snmp-server community ipaddr 192.0.2.0 test-new",
		"snmp-server community ipmask 255.255.255.0 test-new", "snmp-server community rw test-new", "snmp-server community mode test-new"}
	for i, command := range commands {
		for way, fail := range map[string]func() (bool, string, error){
			"refused":             func() (bool, string, error) { return false, "% Invalid input detected at '^' marker. test-new", nil },
			"answered":            func() (bool, string, error) { return true, "Community test-new taken", nil },
			"lost, done":          func() (bool, string, error) { return true, "", &leakyError{command + " was sent"} },
			"lost, not done":      func() (bool, string, error) { return false, "", &leakyError{command + " was sent"} },
			"wrong answer":        func() (bool, string, error) { return true, "", fmt.Errorf("%w: %q", ErrCliWrongAnswer, command) },
			"not sent":            func() (bool, string, error) { return false, "", fmt.Errorf("%w: %q", ErrNotSent, command) },
			"lost, then no list":  func() (bool, string, error) { return true, "", &leakyError{command + " was sent"} },
			"accepted, then lost": func() (bool, string, error) { return true, "", nil },
		} {
			t.Run(command+"/"+way, func(t *testing.T) {
				s, w := newCommunitySwitch(t)
				failed := false
				s.fail = func(c string) (bool, string, error) {
					if failed && strings.HasSuffix(way, " list") || failed && way == "accepted, then lost" {
						if strings.HasPrefix(c, "show ") {
							return false, "", &leakyError{"the session failed over " + command}
						}
					}
					if c != command {
						return false, "", nil
					}
					failed = true
					return fail()
				}
				_, err := w.AddSNMPCommunity(ctx, newName, writeNet, false)
				if err == nil {
					t.Fatal("no error")
				}
				if i == 0 && way == "accepted, then lost" {
					return // the commands after it go through, and the error names none
				}
				noNames(t, err)
				sent := s.changes()
				if len(sent) > len(commands)-1 || !slices.Equal(sent, commands[1:1+len(sent)]) || way != "accepted, then lost" && len(sent) != i {
					t.Errorf("sent %q", sent)
				}
				var stopped *StoppedPartWayError
				text := err.Error()
				switch {
				case i == 0, i == 1 && way == "not sent":
					if !errors.Is(err, ErrNothingChanged) {
						t.Errorf("not as nothing changed: %v", err)
					}
				case strings.HasSuffix(way, " list"), way == "accepted, then lost":
					if !strings.Contains(text, "NOT KNOWN") || errors.Is(err, ErrNothingChanged) {
						t.Errorf("%v", err)
					}
				case !errors.As(err, &stopped):
					t.Errorf("%T: %v", err, err)
				default:
					says := "The switch now has the community at position 3"
					if len(s.list) == 2 {
						says = "There is no community with this name, as before"
					}
					if !strings.Contains(text, says) || len(s.list) == 3 && strings.Contains(text, "CAN BE USED") != s.list[2].Active() {
						t.Errorf("%v, and the switch has %v", err, s.list)
					}
					if len(s.list) == 3 && !strings.Contains(text, `backend "ssh"`) {
						t.Errorf("no backend in %v", err)
					}
				}
			})
		}
	}
}

// Commands that are taken and do nothing are no success.
func TestCommunityCommandsWithoutEffect(t *testing.T) {
	ctx := context.Background()
	for _, inert := range []string{"mode", "ipaddr", "ro", "test-ro"} {
		s, w := newCommunitySwitch(t)
		s.list[0].Access = model.SNMPReadWrite
		s.fail = func(command string) (bool, string, error) {
			if words := strings.Fields(command); strings.Contains(command, "community ") && slices.Contains(words[2:min(4, len(words))], inert) {
				return false, "\n", nil
			}
			return false, "", nil
		}
		var err error
		if inert == "test-ro" {
			_, err = w.RemoveSNMPCommunity(ctx, first, false)
		} else {
			_, err = w.ChangeSNMPCommunity(ctx, first, readNet, false)
		}
		var verify *model.WriteVerificationError
		if !errors.As(err, &verify) || !strings.Contains(err.Error(), "took the command, but did not do it") {
			t.Errorf("%s: %v", inert, err)
		}
		noNames(t, err)
	}
}

// A word for "off" that is not known stops a change once the community is off. The error
// says how to repair it by hand, and the list, a removal and another addition still work.
func TestAnUnknownWordForOff(t *testing.T) {
	ctx := context.Background()
	manual := []string{`"no snmp-server community mode NAME"`, `"show snmpcommunity"`, `"snmp-server community mode NAME"`, `"no snmp-server community NAME"`, "This program can still remove the community"}
	check := func(err error) {
		t.Helper()
		var stopped *StoppedPartWayError
		if !errors.As(err, &stopped) || !strings.Contains(err.Error(), "NOT KNOWN") || !strings.Contains(err.Error(), `Disabled"`) {
			t.Fatalf("%T: %v", err, err)
		}
		for _, says := range manual {
			if !strings.Contains(err.Error(), says) {
				t.Errorf("no %s in %v", says, err)
			}
		}
		if strings.Contains(err.Error(), "cannot repair") {
			t.Errorf("%v", err)
		}
		noNames(t, err)
	}
	s, w := newCommunitySwitch(t)
	s.off = "Disabled"
	_, err := w.ChangeSNMPCommunity(ctx, first, readNet, false)
	check(err)
	if !strings.Contains(err.Error(), "use remove_snmp_community with position 1, backend") {
		t.Errorf("%v", err)
	}
	if len(s.changes()) != 1 {
		t.Errorf("sent %q", s.changes())
	}
	got, err := w.reader.GetSNMPAccess(ctx)
	if err != nil || len(got.Communities) != 2 || got.Communities[0].State != model.SNMPCommunityNotKnown || !strings.Contains(strings.Join(got.Warnings, "\n"), `Disabled" for the access and status of the community at position 1`) {
		t.Errorf("%v, %v", got, err)
	}
	_, err = w.AddSNMPCommunity(ctx, newName, readNet, false)
	check(err)
	if removed, err := w.RemoveSNMPCommunity(ctx, first, false); err != nil || len(s.list) != 2 || strings.Contains(strings.Join(removed.Warnings, "\n"), "rest of the list") {
		t.Errorf("%v, %v", removed, err)
	}

	// It may be the last one that can change the switch.
	s, w = newCommunitySwitch(t)
	s.off, s.list[1].State = "Disabled", model.SNMPCommunityNotInService
	if _, err = w.RemoveSNMPCommunity(ctx, second, false); !errors.Is(err, model.ErrLockOut) || !strings.Contains(err.Error(), "may be the last one") {
		t.Errorf("%v", err)
	}
	// It is not one that stays.
	s, w = newCommunitySwitch(t)
	s.off = "Disabled"
	s.list[0].Access, s.list[0].State = model.SNMPReadWrite, model.SNMPCommunityNotInService
	if _, err = w.RemoveSNMPCommunity(ctx, second, false); !errors.Is(err, model.ErrLockOut) {
		t.Errorf("%v", err)
	}
}

// The whole table can change too, for instance its head.
func TestCommunityTableThatIsNotUnderstoodAfterwards(t *testing.T) {
	ctx := context.Background()
	s, w := newCommunitySwitch(t)
	s.table = func(table string) string {
		if len(s.changes()) > 0 {
			return strings.Replace(table, "Status", "State", 1)
		}
		return table
	}
	_, err := w.ChangeSNMPCommunity(ctx, first, readNet, false)
	if err == nil || !errors.Is(err, ErrCliCommandRejected) {
		t.Fatal(err)
	}
	for _, says := range []string{"NOT KNOWN", `went out was "no snmp-server community mode NAME"`, `"snmp-server community mode NAME" turns it on`} {
		if !strings.Contains(err.Error(), says) {
			t.Errorf("no %s in %v", says, err)
		}
	}
	if n := strings.Count(err.Error(), "does not start with the columns"); n != 1 {
		t.Errorf("the cause is there %d times: %v", n, err)
	}
	noNames(t, err)
}

// The caller gives up while the community is out of service. The change still ends.
func TestCommunityChangeEndsAfterACancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s, w := newCommunitySwitch(t)
	s.during = cancel
	s.fail = func(string) (bool, string, error) { return false, "", nil }
	s.ends = true
	if got, err := w.ChangeSNMPCommunity(ctx, first, readNet, false); err != nil || !got.After.Active() || got.After.AllowFrom != "192.0.2.0/24" {
		t.Errorf("%v, %v, sent %q", got, err, s.changes())
	}
	if ctx.Err() == nil {
		t.Error("it was not cancelled")
	}
}

// What the switch makes of the settings is read before the community is turned on, and
// once more after it.
func TestCommunitySettingsAreCheckedOnBothSides(t *testing.T) {
	ctx := context.Background()
	const on = "snmp-server community mode test-ro"
	s, w := newCommunitySwitch(t)
	s.fail = func(command string) (bool, string, error) {
		if strings.Contains(command, " ipmask ") {
			return false, "\n", nil // taken, and not done
		}
		return false, "", nil
	}
	_, err := w.ChangeSNMPCommunity(ctx, first, readNet, false)
	if verify := new(model.WriteVerificationError); !errors.As(err, &verify) || slices.Contains(s.changes(), on) || s.list[0].Active() {
		t.Errorf("%v, sent %q", err, s.changes())
	}

	s, w = newCommunitySwitch(t)
	s.during = func() {
		if s.calls[len(s.calls)-1] == on {
			s.list[0].Access = model.SNMPReadWrite
		}
	}
	_, err = w.ChangeSNMPCommunity(ctx, first, readNet, false)
	if verify := new(model.WriteVerificationError); !errors.As(err, &verify) || !strings.Contains(err.Error(), "turning the community on") || !strings.Contains(err.Error(), "read-write") {
		t.Errorf("%v", err)
	}
}

func TestCommunityWarningsAboutTheOthers(t *testing.T) {
	ctx := context.Background()
	const others, moved = "the rest of the list changed too", "have moved up by one"
	for name, tc := range map[string]struct {
		ref         model.SNMPCommunityRef
		during      bool
		rest, moves bool
	}{
		"the first":        {first, false, false, true},
		"the last":         {second, false, false, false},
		"and another":      {second, true, true, false},
		"first and others": {first, true, true, true},
	} {
		s, w := newCommunitySwitch(t)
		s.during = func() {
			if tc.during {
				s.list[0].Mask = "255.0.0.0"
			}
		}
		got, err := w.RemoveSNMPCommunity(ctx, tc.ref, true)
		all := strings.Join(got.Warnings, "\n")
		if err != nil || strings.Contains(all, others) != tc.rest || strings.Contains(all, moved) != tc.moves {
			t.Errorf("%s: %v, %s", name, err, all)
		}
	}
}

// What a later command or the end of a console session quotes can be the rest of a table.
func TestQuotesLeaveOutCommunities(t *testing.T) {
	const late = "snmp-server community mode test-new\n"
	for _, text := range []string{quoteStart(late), quoteEnd(manualCommunities), checkAccepted("exit", late).Error()} {
		if strings.Contains(text, "test-new") || strings.Contains(text, "private") || !strings.Contains(text, "not shown") {
			t.Error(text)
		}
	}
	if got := quoteStart("other"); got != `"other"` {
		t.Error(got)
	}
}
