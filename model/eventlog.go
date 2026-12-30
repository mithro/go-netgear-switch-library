package model

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Event is one entry of the switch's own event log (link up/down, PoE,
// spanning tree), mirroring Python models.Event.
//
// It is distinct from the remote-logging configuration (SyslogConfig): this
// is what the switch itself remembers, not where it sends its log.
type Event struct {
	// Message is the event text exactly as the switch holds it, for example
	// "Link Down: 1/0/12". Trailing and inner padding is the firmware's own
	// and is kept.
	Message string `json:"message"`
	// TimeText is the switch's time text exactly as it stands, for example
	// "Dec 10 18:38:17 2026". The switch does not state its time zone, so
	// the text is never converted.
	TimeText string `json:"time_text"`
	// AgeSeconds is the whole seconds between this event and the switch's
	// sysUpTime, read just before the table was walked. It is nil when that
	// cannot be computed, which is always the case on a switch with its
	// clock set. See snmp.ParseEventLog for the exact rule.
	AgeSeconds *int64 `json:"age_seconds"`
}

// EventLog is the switch's event log, newest event first, mirroring Python
// models.EventLog. Events of the same second also come newest first.
type EventLog struct {
	// Total counts every event logged since the switch started, read before
	// the table was walked. It exceeds len(Events) once the 256-entry table
	// has wrapped.
	Total int64 `json:"total"`
	// Events is never nil, so that an empty log encodes as [] in JSON.
	Events []Event `json:"events"`
}

// ForPort returns the events whose message names portName (an ifName such as
// "1/0/12" or "1/g14") as a whole word, so "1/0/1" does not match "1/0/12".
// Total is kept: it describes the switch, not the selection.
func (l EventLog) ForPort(portName string) EventLog {
	events := []Event{}
	for _, e := range l.Events {
		if namesPort(e.Message, portName) {
			events = append(events, e)
		}
	}
	return EventLog{Total: l.Total, Events: events}
}

// Newest returns at most the limit newest events. A limit below 1 is an error
// wrapping ErrConfig.
func (l EventLog) Newest(limit int) (EventLog, error) {
	if limit < 1 {
		return EventLog{}, fmt.Errorf("event limit must be at least 1, not %d: %w", limit, ErrConfig)
	}
	events := append([]Event{}, l.Events[:min(limit, len(l.Events))]...)
	return EventLog{Total: l.Total, Events: events}, nil
}

// namesPort reports whether message contains name with no word character or
// slash on either side. It is Python's (?<![\w/])name(?![\w/]), which Go's
// regexp package cannot express because it has no lookaround.
func namesPort(message, name string) bool {
	if name == "" {
		return false
	}
	for from := 0; ; {
		i := strings.Index(message[from:], name)
		if i < 0 {
			return false
		}
		start := from + i
		before, _ := utf8.DecodeLastRuneInString(message[:start])
		after, _ := utf8.DecodeRuneInString(message[start+len(name):])
		if (start == 0 || !portNameRune(before)) &&
			(start+len(name) == len(message) || !portNameRune(after)) {
			return true
		}
		from = start + 1
	}
}

func portNameRune(r rune) bool {
	return r == '/' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}
