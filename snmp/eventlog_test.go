package snmp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

const testTimeBase, testMessageBase = "1.2.2", "1.2.3"

func scalar(v int64) []Row { return []Row{NewIntRow("1.0", v)} }

// eventRing builds the rows a switch holds after logging total events, one a
// second from its start, with uptime ticks up.
func eventRing(total int, up int64, stamp func(n int) string) EventLogRows {
	in := EventLogRows{
		Total: scalar(int64(total)), TotalAfter: scalar(int64(total)),
		UpTime: scalar(up), UpTimeAfter: scalar(up + 100),
	}
	for n := max(0, total-EventLogCapacity); n < total; n++ {
		row := n % EventLogCapacity
		in.Times = append(in.Times, NewStrRow(fmt.Sprintf("%s.%d", testTimeBase, row), stamp(n)))
		in.Messages = append(in.Messages, NewStrRow(fmt.Sprintf("%s.%d", testMessageBase, row), fmt.Sprintf("event %d", n)))
	}
	return in
}

func uptimeStamp(n int) string {
	return time.Unix(int64(n), 0).UTC().Format("Jan 02 15:04:05 2006")
}

func parseRing(in EventLogRows) (model.EventLog, error) {
	return ParseEventLog(in, testTimeBase, testMessageBase)
}

func TestParseEventLogOrdersTheRing(t *testing.T) {
	for _, total := range []int{0, 1, 255, 256, 257, 1000} {
		log, err := parseRing(eventRing(total, int64(total)*100+500, uptimeStamp))
		if err != nil {
			t.Fatalf("total %d: %v", total, err)
		}
		if log.Total != int64(total) || log.Events == nil || len(log.Events) != min(total, EventLogCapacity) {
			t.Fatalf("total %d: got total %d and %d events", total, log.Total, len(log.Events))
		}
		for i, e := range log.Events {
			n := total - 1 - i
			if e.Message != fmt.Sprintf("event %d", n) {
				t.Fatalf("total %d: event %d = %q, want event %d", total, i, e.Message, n)
			}
			if want := int64(total + 5 - n); e.AgeSeconds == nil || *e.AgeSeconds != want {
				t.Fatalf("total %d: event %d age = %v, want %d", total, i, e.AgeSeconds, want)
			}
		}
	}
}

func TestParseEventLogLeavesOutOverwrittenRows(t *testing.T) {
	in := eventRing(1000, 100500, uptimeStamp)
	in.TotalAfter = scalar(1010)
	log, err := parseRing(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(log.Events) != 246 || log.Total != 1000 {
		t.Fatalf("got %d events, total %d; want 246 and 1000", len(log.Events), log.Total)
	}
	if last := log.Events[245].Message; last != "event 754" {
		t.Errorf("oldest kept = %q, want event 754", last)
	}
}

func TestParseEventLogAges(t *testing.T) {
	tests := []struct {
		name, stamp string
		up          int64
		want        *int64
	}{
		{"clock set", "Dec 10 18:38:17 2026", 100, nil},
		{"last year of an unset clock", "Dec 31 23:59:59 1999", 0, nil}, // checked below
		{"slightly ahead", "Jan 01 00:01:00 1970", 0, model.Ptr(int64(0))},
		{"one wrap", "Jan 01 00:01:01 1970", 0, model.Ptr(int64((1<<32 - 6100) / 100))},
		{"before 1970", "Dec 31 23:59:59 1969", 100, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log, err := parseRing(eventRing(1, tt.up, func(int) string { return tt.stamp }))
			if err != nil {
				t.Fatal(err)
			}
			got := log.Events[0].AgeSeconds
			if strings.HasSuffix(tt.stamp, "1999") {
				if got == nil || *got < 0 {
					t.Errorf("age = %v, want a value", got)
				}
				return
			}
			if (got == nil) != (tt.want == nil) || (got != nil && *got != *tt.want) {
				t.Errorf("age = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseEventLogRefusals(t *testing.T) {
	tests := []struct {
		name   string
		change func(*EventLogRows)
		want   string
	}{
		{"no total", func(in *EventLogRows) { in.Total = nil }, "total is not a count"},
		{"no uptime", func(in *EventLogRows) { in.UpTimeAfter = nil }, "sysUpTime is not a tick count"},
		{"total went down", func(in *EventLogRows) { in.TotalAfter = scalar(3) }, "restarted or its event log was cleared"},
		{"uptime went down", func(in *EventLogRows) { in.UpTimeAfter = scalar(1) }, "restarted during the read"},
		{"whole ring replaced", func(in *EventLogRows) { in.TotalAfter = scalar(556) }, "enough to have replaced every row"},
		{"row missing", func(in *EventLogRows) { in.Messages = in.Messages[1:] }, "message column does not match"},
		{"extra row", func(in *EventLogRows) {
			in.Times = append(in.Times, NewStrRow(testTimeBase+".256", uptimeStamp(1)))
		}, "rows [256] should not exist"},
		{"bad layout", func(in *EventLogRows) { in.Times[0] = NewStrRow(testTimeBase+".44", "1970-01-01") }, "is not 'Mon DD"},
		{"bad month", func(in *EventLogRows) { in.Times[0] = NewStrRow(testTimeBase+".44", "Foo 01 00:00:00 1970") }, "is not 'Mon DD"},
		{"impossible date", func(in *EventLogRows) { in.Times[0] = NewStrRow(testTimeBase+".44", "Feb 30 00:00:00 1970") }, "is not a real time"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := eventRing(300, 100000, uptimeStamp) // the first row held is 44
			tt.change(&in)
			_, err := parseRing(in)
			if !errors.Is(err, model.ErrSNMP) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want ErrSNMP containing %q", err, tt.want)
			}
		})
	}
	// A lower uptime right after the 32-bit wrap is not a restart.
	in := eventRing(1, 1<<32-100, func(int) string { return "Dec 10 18:38:17 2026" })
	in.UpTimeAfter = scalar(50)
	if _, err := parseRing(in); err != nil {
		t.Errorf("uptime wrap: %v", err)
	}
}

func TestGetEventLogRefusesUnprovenModels(t *testing.T) {
	for _, m := range model.Models() {
		if !m.HasBackend(model.BackendSNMP) || m.SNMPEventLog {
			continue
		}
		client := newFakeReaderClient(nil)
		r, err := NewReader(client, m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.GetEventLog(context.Background()); !errors.Is(err, model.ErrUnsupportedCapability) {
			t.Errorf("%s: error = %v, want ErrUnsupportedCapability", m.Key, err)
		}
		if len(client.walked)+len(client.getCalls) != 0 {
			t.Errorf("%s: asked the switch before refusing", m.Key)
		}
	}
}

func TestParsePortName(t *testing.T) {
	names := []Row{NewStrRow(IfName+".1", "1/0/1"), NewStrRow(IfName+".2", ""), NewStrRow(IfName+".77", "lag 1")}
	types := []Row{NewIntRow(IfType+".1", EthernetCsmacd), NewIntRow(IfType+".2", EthernetCsmacd), NewIntRow(IfType+".77", 161)}
	if got, err := ParsePortName(names, types, 1); got != "1/0/1" || err != nil {
		t.Errorf("port 1 = %q, %v", got, err)
	}
	for port, want := range map[int]string{2: "no interface name", 3: "is not a port", 77: "is not a port"} {
		if _, err := ParsePortName(names, types, port); !errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), want) {
			t.Errorf("port %d error = %v, want ErrConfig containing %q", port, err, want)
		}
	}
}

func TestParsePortStatusKeepsOperStatus(t *testing.T) {
	admin := []Row{NewIntRow(IfAdminStatus+".1", 1), NewIntRow(IfAdminStatus+".2", 1), NewIntRow(IfAdminStatus+".3", 1)}
	oper := []Row{NewIntRow(IfOperStatus+".1", 1), NewIntRow(IfOperStatus+".2", 7)}
	ports, err := ParsePortStatus(admin, oper, nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ports[0].OperStatus == nil || *ports[0].OperStatus != 1 || !ports[0].LinkUp {
		t.Errorf("port 1 = %+v, want oper status 1 and link up", ports[0])
	}
	if ports[1].OperStatus == nil || *ports[1].OperStatus != 7 || ports[1].LinkUp {
		t.Errorf("port 2 = %+v, want oper status 7 and link down", ports[1])
	}
	if ports[2].OperStatus != nil {
		t.Errorf("port 3 oper status = %d, want nil", *ports[2].OperStatus)
	}
}

// The switch logs commands, and the name of a community is a secret.
// More commands are in the tests of internal/cmdsecret.
func TestParseEventLogHidesSecrets(t *testing.T) {
	for message, want := range map[string]string{
		"snmp-server community Zzqx":                                  "snmp-server community (hidden)",
		"CLI:admin: no snmp-server community Zzqx":                    "CLI:admin: no snmp-server community (hidden)",
		"snmp-server community ipaddr 192.0.2.0 Zzqx":                 "snmp-server community ipaddr 192.0.2.0 (hidden)",
		"snmp-server community ipmask 255.255.255.0 Zzqx":             "snmp-server community ipmask 255.255.255.0 (hidden)",
		"no snmp-server community mode Zzqx":                          "no snmp-server community mode (hidden)",
		"snmp-server community ro Zzqx":                               "snmp-server community ro (hidden)",
		"SNMP-Server  Community RW  Zzqx ":                            "SNMP-Server  Community RW  (hidden)",
		"snmp-server community Zzqx rw ipaddress 192.0.2.7":           "snmp-server community (hidden)",
		`snmp-server community "Zzqx Zzqx"`:                           "snmp-server community (hidden)",
		"snmp-s com modeZzqx rw":                                      "snmp-s com (hidden)",
		"snmp-server community ipa 192.0.2.0 Zzqx":                    "snmp-server community (hidden)",
		"snmp-server community mode Zzqx\nsnmp-server community Zzqx": "snmp-server community mode (hidden)\nsnmp-server community (hidden)",
		"snmp-server community ro":                                    "snmp-server community (hidden)",
		"snmptrap Zzqx ipaddr 192.0.2.7 snmpversion snmpv2":           "snmptrap (hidden)",
		"CLI:admin: no snmptrap Zzqx ip6addr 2001:db8::7":             "CLI:admin: no snmptrap (hidden)",
		"snmptrap snmpversion Zzqx 192.0.2.7 snmpv1":                  "snmptrap snmpversion (hidden)",
		"snmptrap ipaddr Zzqx 192.0.2.7 192.0.2.8":                    "snmptrap ipaddr (hidden)",
		"no snmptrap mode Zzqx 192.0.2.7":                             "no snmptrap mode (hidden)",
		"SNMPTRAP mode":                                               "SNMPTRAP (hidden)",
		`snmpt "Zzqx Zzqx" ipaddr 192.0.2.7`:                          "snmpt (hidden)",
		"snmptrap source-interfaceZzqx ipaddr 192.0.2.7":              "snmptrap (hidden)",
		"snmptrap Zzqx ipaddr 192.0.2.7\nsnmptrap source-interface 1": "snmptrap (hidden)\nsnmptrap source-interface 1",
		"no snmptrap source-interface":                                "no snmptrap source-interface",
		"snmp-server host 192.0.2.7 Zzqx":                             "snmp-server host 192.0.2.7 (hidden)",
		"snmp-server host 192.0.2.7 traps version 2 Zzqx":             "snmp-server host 192.0.2.7 (hidden)",
		"snmp-server community-group Zzqx admins":                     "snmp-server community-group (hidden)",
		"username snmpv3 encryption office des Zzqx":                  "username snmpv3 encryption office des (hidden)",
		"username office password Zzqx level 15":                      "username office password (hidden)",
		"copy scp://office:Zzqx@192.0.2.7/x nvram:script":             "copy scp://office:(hidden)@192.0.2.7/x nvram:script",
		"Password changed for user office":                            "Password changed for user office",
		"snmp-server enable traps linkmode":                           "snmp-server enable traps linkmode",
		"snmpTrapTask: queue is full":                                 "snmpTrapTask: queue is full",
		"snmp-server contact office":                                  "snmp-server contact office",
		"Link Up: 1/0/7  ":                                            "Link Up: 1/0/7  ",
		"SNMP community list changed":                                 "SNMP community list changed",
	} {
		in := eventRing(1, 500, uptimeStamp)
		in.Messages[0] = NewStrRow(testMessageBase+".0", message)
		log, err := parseRing(in)
		if err != nil || len(log.Events) != 1 || log.Events[0].Message != want {
			t.Errorf("%q: %v, %v; want %q", message, log.Events, err, want)
		}
	}
}
