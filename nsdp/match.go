package nsdp

// Which datagram answers which request, as Python's protocols/nsdp/match.py
// decides it. A reply is accepted only if it comes from the switch's own IP
// address, carries the request's sequence number and is the response to that
// operation. Anything else is ignored, and named in the error if no answer comes.
//
// What this rests on:
//
//   - GS110EMX: measured by the Python project on 2026-12-30 on three units
//     (10.1.5.25, .26 and .27; firmware not read in that run), each sent two reads
//     from port 63321 with sequence numbers 0x1234 and 0xBEEF. Every reply came
//     from the switch's own address and port 63322 with the same number. The
//     number's upper two bytes were sent as zero and not looked at. Recorded in
//     testdata/gs110emx_reply_headers.json. Replies to writes were not looked at;
//     that they echo the number too is assumed.
//   - GS105PE and GS305EP: assumed, not measured on hardware. The Python project
//     found that the original GS105PE firmware 1.6.0.17, run in a simulator,
//     echoes the number, and that four other clients accept no other one.
//
// The sender's port is not checked, because of the two unmeasured models: it
// would add nothing to the checks above, and a wrong guess would drop good
// replies.

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
)

// lastSequence is one sequence for every client in the process, from a random
// start. A client often lives for one call, so counting from 1 in each would give
// a late reply to the last one the number of the next one's request.
var lastSequence atomic.Uint32

func init() { lastSequence.Store(rand.Uint32N(0xFFFF)) }

// nextSequence returns a number that no other recent request of this process
// has, from 1 to 0xFFFF: larger ones were never tried on a real switch.
func nextSequence() uint32 {
	for {
		last := lastSequence.Load()
		next := last%0xFFFF + 1
		if lastSequence.CompareAndSwap(last, next) {
			return next
		}
	}
}

// reasonsKept is how many different ignored datagrams an error describes.
const reasonsKept = 3

// matcher finds the answer to request among the datagrams that arrive.
type matcher struct {
	request Packet
	address netip.Addr
	ignored int
	reasons []string
}

// match returns the decoded answer, or false for a datagram that is not it.
func (m *matcher) match(data []byte, sender netip.Addr) (*Packet, bool) {
	want := OpReadResponse
	if m.request.Op == OpWriteRequest {
		want = OpWriteResponse
	}
	reply, err := DecodePacket(data)
	switch {
	case err != nil:
		m.ignore("a malformed one from %s: %v", sender, err)
	case sender != m.address:
		m.ignore("one from %s, another address", sender)
	case reply.Sequence != m.request.Sequence:
		m.ignore("one with sequence number %d, not %d", reply.Sequence, m.request.Sequence)
	case reply.Op != want:
		m.ignore("a %s, expected %s", reply.Op, want)
	default:
		return &reply, true
	}
	return nil, false
}

func (m *matcher) ignore(format string, a ...any) {
	m.ignored++
	reason := fmt.Sprintf(format, a...)
	if len(m.reasons) < reasonsKept && !slices.Contains(m.reasons, reason) {
		m.reasons = append(m.reasons, reason)
	}
}

// unanswered says what is known of a request that got no answer.
func (m *matcher) unanswered() string {
	text := ""
	if m.request.Op == OpWriteRequest {
		text = "; the write was sent, so whether it took effect is unknown"
	}
	if m.ignored > 0 {
		return text + fmt.Sprintf("; %d datagram(s) arrived that do not answer it: %s",
			m.ignored, strings.Join(m.reasons, "; "))
	}
	return text + "; nothing came back at all"
}
