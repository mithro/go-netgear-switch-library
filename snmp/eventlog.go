package snmp

// eventlog.go: the switch's own event log, ported from Python's
// protocols/snmp/parse.py (parse_event_log, parse_port_name) and
// snmp_read.py (get_event_log, get_port_name) at 8128311.

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

const (
	// EventLogCapacity is how many events the switch's own table holds. Both
	// captured switches (GSM7252PS and S3300, 12 Dec 2026) answered exactly
	// 256 rows with totals of 12137 and 3773.
	EventLogCapacity = 256

	// eventLogMaxRepetitions is the GETBULK max-repetitions for the two
	// event-log column walks only. It is not safe in general: a GS728TPP
	// answered a large bulk walk with truncated rows and no error. Here a
	// short or mixed table is refused by ParseEventLog.
	eventLogMaxRepetitions = 50

	// firstClockYear: a switch with no clock set stamps events 1 January
	// 1970 plus its uptime. Any year from this one on means a clock is set.
	firstClockYear = 2000

	// upTimeWrapTicks: sysUpTime is a 32-bit count of 1/100 s, so it wraps
	// about every 497 days.
	upTimeWrapTicks = int64(1) << 32
	// stampToleranceTicks is how far a stamp may be ahead of sysUpTime
	// before it counts as a wrap.
	stampToleranceTicks = 60 * 100
	// wrapWindowTicks: a read begun this close to the wrap may have crossed
	// it, so a lower sysUpTime at its end is not then taken for a restart.
	wrapWindowTicks = 10 * 60 * 100
)

var eventTimeRE = regexp.MustCompile(`^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})$`)

// communityInEventREs match a command with the name of an SNMP community, which is a secret,
// up to the name. The words before it are optional, and the switch takes the start of a word
// for the word.
//
// From NETGEAR's manuals: snmp-server community and snmptrap, whose name is the community
// that a trap is sent with. They have neither snmp-server host nor community-group, which
// other switches do.
var communityInEventREs = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(\bsnmp-s[a-z]*\s+com[a-z-]*\s+(?:(?:ipaddr(?:ess)?|ipmask)\s+[0-9.]+\s+|(?:mode|ro|rw)\s+)*)\S.*`),
	regexp.MustCompile(`(?i)(\bsnmp-s[a-z]*\s+ho[a-z]*\s+\S+\s+)\S.*`),
	regexp.MustCompile(`(?i)(\bsnmpt(?:r(?:ap?)?)?\s+(?:(?:snmpversion|ipaddr|mode)\s+)?)\S.*`),
}

// trapSourceRE matches the one form of snmptrap that has no name.
var trapSourceRE = regexp.MustCompile(`(?i)^snmptrap\s+source-interface\b`)

// hideCommunity takes the name out of a message. What follows the name goes too, since a
// name in quotes can have spaces.
func hideCommunity(message string) string {
	for _, re := range communityInEventREs {
		message = re.ReplaceAllStringFunc(message, func(command string) string {
			if trapSourceRE.MatchString(command) {
				return command
			}
			return re.ReplaceAllString(command, "${1}(hidden)")
		})
	}
	return message
}

var eventMonths = map[string]time.Month{
	"jan": time.January, "feb": time.February, "mar": time.March,
	"apr": time.April, "may": time.May, "jun": time.June,
	"jul": time.July, "aug": time.August, "sep": time.September,
	"oct": time.October, "nov": time.November, "dec": time.December,
}

// EventLogRefusal returns why the event log of model m cannot be read over
// SNMP, or "" if it can. unverified is true when the only obstacle is that no
// real switch of that model has been captured, and false when the model has no
// vendor subtree to hold the log.
func EventLogRefusal(m *model.SwitchModel) (reason string, unverified bool) {
	if !HasVendorOids(m) {
		return fmt.Sprintf("model %q registers no Netgear vendor OID subtree, and the event log "+
			"lives under it; an empty result would be indistinguishable from a switch that has "+
			"logged nothing", m.Key), false
	}
	if !m.SNMPEventLog {
		return fmt.Sprintf("model %q: no capture of this model's SNMP agent proves the vendor "+
			"event-log table (UNVERIFIED-pending-capture); only a GSM7252PS and an S3300 have "+
			"been captured", m.Key), true
	}
	return "", false
}

// GetEventLog reads the switch's own event log (link up and down, PoE, spanning
// tree), newest event first. For where the switch sends its log, use
// [Reader.GetSyslog].
//
// Only gsm7252ps and gsm7228ps (S3300) are supported. Any other model gives an
// error wrapping [model.ErrUnsupportedCapability].
//
// The switch keeps its last 256 events, and reading them takes about 5 s on a
// real switch. Events logged during the read do not make it fail: the entries
// they replaced are left out. An error wrapping [model.ErrSNMP] means the
// switch restarted, its log was cleared, or everything was replaced during the
// read. See [ParseEventLog] for how ages are worked out.
//
// Messages name a port as the switch does, for example 1/0/12 or 1/g14. To
// select one port, look up its name with [Reader.GetPortName] and pass it to
// the ForPort method of [model.EventLog].
func (r *Reader) GetEventLog(ctx context.Context) (model.EventLog, error) {
	if reason, _ := EventLogRefusal(r.model); reason != "" {
		return model.EventLog{}, fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	vendor, err := GetVendorOids(r.model)
	if err != nil {
		return model.EventLog{}, err
	}
	scalars := []string{vendor.EventLogTotal, SysUpTime}
	head, err := r.client.Get(ctx, scalars)
	if err != nil {
		return model.EventLog{}, err
	}
	times, err := walkBulk(ctx, r.client, vendor.EventLogTime, eventLogMaxRepetitions)
	if err != nil {
		return model.EventLog{}, err
	}
	messages, err := walkBulk(ctx, r.client, vendor.EventLogMessage, eventLogMaxRepetitions)
	if err != nil {
		return model.EventLog{}, err
	}
	tail, err := r.client.Get(ctx, scalars)
	if err != nil {
		return model.EventLog{}, err
	}
	return ParseEventLog(EventLogRows{
		Total:       rowsFor(head, vendor.EventLogTotal),
		UpTime:      rowsFor(head, SysUpTime),
		Times:       times,
		Messages:    messages,
		TotalAfter:  rowsFor(tail, vendor.EventLogTotal),
		UpTimeAfter: rowsFor(tail, SysUpTime),
	}, vendor.EventLogTime, vendor.EventLogMessage)
}

// GetPortName returns the switch's own name (ifName) for a physical port, which
// is how event-log messages spell it. It walks two columns where GetPorts walks
// eight. A number that is not a physical port of the switch gives an error
// wrapping [model.ErrConfig].
func (r *Reader) GetPortName(ctx context.Context, port int) (string, error) {
	cols, err := walkAll(ctx, r.client, IfName, IfType)
	if err != nil {
		return "", err
	}
	return ParsePortName(cols[0], cols[1], port)
}

// ParsePortName returns the ifName of a physical port from a walk of [IfName]
// and one of [IfType]. It returns an error wrapping [model.ErrConfig] if the
// port does not exist, is not a physical port, or has no name.
func ParsePortName(names, ifTypes []Row, port int) (string, error) {
	physical, err := physicalPorts(ifTypes)
	if err != nil {
		return "", err
	}
	named, err := IndexStrColumn(names, IfName)
	if err != nil {
		return "", err
	}
	name, ok := named[port]
	if !ok || (physical != nil && !physical[port]) {
		return "", fmt.Errorf("port %d is not a port of this switch: %w", port, model.ErrConfig)
	}
	if name == "" {
		return "", fmt.Errorf("port %d has no interface name on this switch: %w", port, model.ErrConfig)
	}
	return name, nil
}

func rowsFor(rows []Row, oid string) []Row {
	var out []Row
	for _, row := range rows {
		if strings.TrimLeft(row.OID, ".") == oid {
			out = append(out, row)
		}
	}
	return out
}

// EventLogRows is the input of [ParseEventLog]: the two table columns, and the
// two scalars read before and after them.
type EventLogRows struct {
	// Total and TotalAfter are the count of events logged since the switch
	// started. UpTime and UpTimeAfter are [SysUpTime]. The plain names were
	// read before the table was walked and the After names after it. Times and
	// Messages are the walks of the time and message columns.
	Total, UpTime, Times, Messages, TotalAfter, UpTimeAfter []Row
}

// ParseEventLog turns the vendor event-log columns into a [model.EventLog],
// newest event first. timeBase and messageBase are the column OIDs,
// EventLogTime and EventLogMessage of [VendorOids].
//
// The table is a ring of [EventLogCapacity] rows: event number n, counting from
// 0 since the switch started, is in row n % 256. This was measured on a
// GSM7252PS and an S3300 on 12 December 2026.
//
// A walk takes seconds, and a busy switch logs events meanwhile. With T0 the
// total before and T1 the total after, new events overwrite exactly rows T0 %
// 256 to (T1-1) % 256. The result holds the events numbered below T0 that were
// not overwritten, and its Total is T0. It is an error wrapping [model.ErrSNMP]
// if nothing can be trusted: 256 or more new events, a total or uptime that
// went backwards (a restart or a cleared log), or a table whose rows do not
// match its total.
//
// A switch with no clock set stamps its events from 1 January 1970 plus its
// uptime. Only for these, recognised by a year before 2000, is AgeSeconds set.
// On a switch with its clock set it is nil, because the switch does not state
// its time zone.
//
// sysUpTime wraps about every 497 days. The uptime is taken as sysUpTime plus
// the fewest whole wraps that put it no earlier than the newest such stamp,
// allowing 60 s of disagreement. If nothing was logged since the last wrap,
// every age is too small by a multiple of about 497 days, and this cannot be
// detected.
//
// If a message has a command with the name of an SNMP community, such as "snmp-server
// community" or "snmptrap", "(hidden)" stands for the name and what follows. The switch's own log, and the syslog servers that it sends to, still
// have the name.
func ParseEventLog(in EventLogRows, timeBase, messageBase string) (model.EventLog, error) {
	t0, ok0 := firstInt(in.Total)
	t1, ok1 := firstInt(in.TotalAfter)
	if !ok0 || t0 < 0 || !ok1 {
		return model.EventLog{}, errSNMP("event log total is not a count: %v, then %v",
			rowValues(in.Total), rowValues(in.TotalAfter))
	}
	ticks, okT := firstInt(in.UpTime)
	ticksAfter, okA := firstInt(in.UpTimeAfter)
	if !okT || ticks < 0 || !okA || ticksAfter < 0 {
		return model.EventLog{}, errSNMP("sysUpTime is not a tick count: %v, then %v",
			rowValues(in.UpTime), rowValues(in.UpTimeAfter))
	}
	if t1 < t0 {
		return model.EventLog{}, errSNMP("the switch restarted or its event log was cleared during "+
			"the read (total %d, then %d)", t0, t1)
	}
	if ticksAfter < ticks && ticks < upTimeWrapTicks-wrapWindowTicks {
		// Too far from the 32-bit wrap for this to be one: the switch
		// restarted, so old times may sit beside new messages.
		return model.EventLog{}, errSNMP("the switch restarted during the read (sysUpTime %d, then "+
			"%d; total %d, then %d)", ticks, ticksAfter, t0, t1)
	}
	if t1-t0 >= EventLogCapacity {
		return model.EventLog{}, errSNMP("%d events were logged while the event log was read (total "+
			"%d, then %d), enough to have replaced every row", t1-t0, t0, t1)
	}

	timeText, err := IndexStrColumn(in.Times, timeBase)
	if err != nil {
		return model.EventLog{}, err
	}
	messageText, err := IndexStrColumn(in.Messages, messageBase)
	if err != nil {
		return model.EventLog{}, err
	}

	// Events still in their rows when the walk ended, newest first.
	var rows []int
	allowed := map[int]bool{}
	for n := t0 - 1; n >= max(0, t1-EventLogCapacity); n-- {
		rows = append(rows, int(n%EventLogCapacity))
		allowed[int(n%EventLogCapacity)] = true
	}
	// Rows that events logged during the walk wrote to may also be present.
	for n := t0; n < t1; n++ {
		allowed[int(n%EventLogCapacity)] = true
	}
	if err := checkEventColumn("time", timeText, rows, allowed, t0, t1); err != nil {
		return model.EventLog{}, err
	}
	if err := checkEventColumn("message", messageText, rows, allowed, t0, t1); err != nil {
		return model.EventLog{}, err
	}

	// stamps[i] is event i's uptime stamp in ticks, or -1 if it has none.
	stamps := make([]int64, len(rows))
	newest := int64(-1)
	for i, row := range rows {
		when, err := parseEventTime(timeText[row], timeBase, row)
		if err != nil {
			return model.EventLog{}, err
		}
		stamps[i] = -1
		if when.Year() >= 1970 && when.Year() < firstClockYear {
			stamps[i] = when.Unix() * 100
			newest = max(newest, stamps[i])
		}
	}
	upTicks := ticks
	if ahead := newest - stampToleranceTicks - ticks; ahead > 0 {
		upTicks += (ahead + upTimeWrapTicks - 1) / upTimeWrapTicks * upTimeWrapTicks
	}

	events := make([]model.Event, len(rows))
	for i, row := range rows {
		events[i] = model.Event{Message: hideCommunity(messageText[row]), TimeText: timeText[row]}
		if stamps[i] >= 0 {
			events[i].AgeSeconds = model.Ptr(max(0, upTicks-stamps[i]) / 100)
		}
	}
	return model.EventLog{Total: t0, Events: events}, nil
}

// checkEventColumn refuses a column that lacks a row it should hold, or holds
// one it should not.
func checkEventColumn(name string, column map[int]string, rows []int, allowed map[int]bool, t0, t1 int64) error {
	var missing, extra []int
	for _, row := range rows {
		if _, ok := column[row]; !ok {
			missing = append(missing, row)
		}
	}
	for row := range column {
		if !allowed[row] {
			extra = append(extra, row)
		}
	}
	if len(missing) == 0 && len(extra) == 0 {
		return nil
	}
	return errSNMP("event log %s column does not match its total: the switch counts %d events "+
		"(then %d), so rows %v are missing and rows %v should not exist",
		name, t0, t1, firstSorted(missing), firstSorted(extra))
}

// firstSorted returns the five smallest rows, for an error message.
func firstSorted(rows []int) []int {
	sorted := slices.Sorted(slices.Values(rows))
	return sorted[:min(5, len(sorted))]
}

func rowValues(rows []Row) []any {
	out := make([]any, len(rows))
	for i, row := range rows {
		out[i] = row.Value
	}
	return out
}

// parseEventTime reads the switch's "Mon DD HH:MM:SS YYYY" text. The result
// is in UTC only for arithmetic: the switch states no time zone. Any other
// layout, or a date the calendar lacks, is an error, never a guess.
func parseEventTime(text, base string, row int) (time.Time, error) {
	where := fmt.Sprintf("%s.%d", base, row)
	m := eventTimeRE.FindStringSubmatch(text)
	var month time.Month
	if m != nil {
		month = eventMonths[strings.ToLower(m[1])]
	}
	if month == 0 {
		return time.Time{}, errOID(where, "event time %q is not 'Mon DD HH:MM:SS YYYY'", text)
	}
	var n [5]int // day, hour, minute, second, year
	for i := range n {
		n[i], _ = strconv.Atoi(m[i+2]) // the pattern admits only digits
	}
	when := time.Date(n[4], month, n[0], n[1], n[2], n[3], 0, time.UTC)
	// time.Date normalises an impossible date instead of refusing it.
	if n[4] < 1 || when.Month() != month || when.Day() != n[0] ||
		when.Hour() != n[1] || when.Minute() != n[2] || when.Second() != n[3] {
		return time.Time{}, errOID(where, "event time %q is not a real time", text)
	}
	return when, nil
}
