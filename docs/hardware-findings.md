# Live-Hardware Findings (principle 5 reconciliation backlog)

Divergences observed between the Go library and real switches during opt-in
hardware smokes. Each must be resolved (fix the code, or fix the mock+seed to
match the device and re-capture) before the completion audit. Per principle 4,
resolution requires captured device output, not a guess.

## Gate-2 (2026-08-20): live re-verification + fake-fidelity fixes

Three real switches were read live this session, over both SNMP and NSDP
(read-only, per the approved hardware-write policy): m4300-24x @10.1.5.13
(firmware 12.0.13.8), gsm7252ps @10.1.5.22 (firmware 10.0.0.53), and
gs110emx @10.1.5.25 (firmware 1.0.2.8). All three readers work against
their live firmware; no new library defect was found. The live reads DID
surface three places where the Go virtual-switch FAKE had drifted from
what real hardware actually returns -- all three are fixed below, each
grounded in a committed real capture plus this session's own live reads
(principle 5: the fake must match hardware, not the other way round).

### Fix 1 -- LLDP Port ID: fake rendered raw bytes, hardware renders hex

Two committed real captures --
`webui/testdata/http/m4300_lldpRemoteInventory.html` (PortId
`E4:5F:01:8D:F4:FD`) and
`fastpath/testdata/cli/m4300_24x_show_lldp_remote_device_all.txt` -- show
real hardware renders a MAC-address-subtype `lldpRemPortId` as UPPERCASE
COLON-HEX, same as Chassis ID, never as raw bytes. The Go fake hex-encoded
Chassis ID but passed a MAC-subtype Port ID through RAW in three
renderers: `virtual/web_gsm7252ps.go` `RenderXELLDP` (XE HTTP LLDP page,
serving gsm7252ps/gsm7228ps/m4300-24x/m4300-16x), `virtual/
cliface_render.go` `renderLLDP` (FASTPATH telnet/CLI, all FASTPATH
models), and `virtual/web_gs728tpp.go`'s `goAheadLLDPIDText` (GS728TPP
GoAhead page) had a naive `len==6` hex check that would have mangled a
genuinely textual 6-character interface-name Port ID (e.g. `"1/xg51"`).

Fixed with one shared decision helper, `isMACShapedLLDPID` (`virtual/
web_gsm7252ps.go`): hex-encode a Port ID/Chassis ID ONLY when it is
exactly 6 bytes AND not printable ASCII (0x20-0x7E). Deliberately the
STRICT ASCII range, not the wider printable-Latin-1 definition
`snmp/parse.go`'s `formatPortID`/`isPrintableLatin1` uses for the
identical ambiguity on live SNMP-sourced values -- that function only
ever reaches its printability check for a value the SNMP transport
already decided was text; this package has no such upstream signal to
lean on, and the wider Latin-1 check was verified (against this package's
own gs728tpp seed) to misclassify a genuine raw MAC whose bytes happen to
all be Latin-1-printable. Verified live: telnet into a running
`gngsw-virtual -model m4300-24x` fake and `show lldp remote-device all`
now renders `88:A2:9E:80:87:01` / `E4:5F:01:8D:F4:FD`, not raw bytes;
`gngsw identify` unaffected.

### Fix 2 -- sysObjectID: fake values were unverified placeholders

`virtual/seed.go`'s `SeedM4300_24X`/`SeedGSM7252PS` carried sysObjectID
values explicitly documented (by both this Go port and the pinned Python
reference's own `seed.py`) as "UNVERIFIED virtual/test placeholder ...
NOT a claim about the real device's sysObjectID". This session's live
SNMP GET replaced them with the real measured values: m4300-24x
@10.1.5.13 = `1.3.6.1.4.1.4526.100.1.34`; gsm7252ps @10.1.5.22 =
`1.3.6.1.4.1.4526.100.1.10`. `snmp.SysObjectIDModels` (the sysObjectID ->
model detection map) was deliberately left unchanged -- it only contains
OIDs proven to identify a model, and both switches already detect fine
via `DetectModelFromSysDescr`. Verified: `gngsw identify` against the
fake now reports the real sysObjectID for both models.

### Fix 3 -- Stats packets: fake m4300-24x served null RxPackets/TxPackets

`virtual/seed.go`'s `SeedM4300_24X` never set `PortSim.RxUcast`/`TxUcast`,
so the fake served `-`/null RxPackets/TxPackets on every m4300-24x port,
while real hardware always answers them (this session, live port 1:
RxPackets~=20455434750, TxPackets~=18675057818). Fixed by wiring in the
per-port packet counters ALREADY PRESENT in the committed capture
`virtual/testdata/captures/m4300-24x.json`'s own `"stats"` section --
the same capture this seed's RxOctets/TxOctets/RxErrors/TxErrors were
already transcribed from; the packet counts were simply never wired into
the seed. `SeedGSM7252PS` already did this correctly and needed no
change.

### Cross-language ripple

All three fixes make the Go fake MORE faithful to real hardware than the
pinned Python reference implementation's own fake, whose seed data still
carries the placeholder/omission (that repo is read-only from here). Per
the established Go-fake-ahead-of-Python-fake precedent (the existing
`_KNOWN_LLDP_PORT_ID_DIVERGENCE` exclusion, `crosstest/python/
cc3_read_diff.py`), this was resolved as documented, self-verifying
exclusions rather than by reverting the hardware-faithful fixes:
- `_KNOWN_LLDP_PORT_ID_DIVERGENCE` grew from 2 to 3 entries (added
  m4300-24x/telnet, matching the pre-existing m4300-24x/http entry).
- `_KNOWN_LLDP_SYSNAME_DIVERGENCE` (new): m4300-16x/telnet local_port 16's
  raw Port ID bytes happen to embed a literal ASCII LF, which used to
  corrupt both fakes' fixed-width CLI table row identically (masking the
  divergence); Go's fix removed the embedded control byte, so only the
  still-unfixed Python fake's row remains corrupted.
- `_KNOWN_STATS_PACKETS_DIVERGENCE` (new): m4300-24x/{snmp,http,telnet}
  exclude only `rx_packets`/`tx_packets` from `get_stats`, every port row.

All 183 CC3 read triples still run; ten of them (up from six) now carry a
documented, self-verifying substitution instead of a plain differential.
See `test/crosslang/python_driver_test.go`'s `TestPythonLibVsGoFake_
AllBackends` doc comment and `cc3_read_diff.py` for the full, cited
rationale. `make crosslang` is green across all four suites.

### Other observations (not fixed this session)

- The gs110emx seed's port descriptions have drifted from the switch's
  current live configuration at 10.1.5.25 (cosmetic; does not affect any
  parser or read-op correctness). Left as a fixture-refresh opportunity,
  not fixed here.
- The gs110emx NSDP responder rate-locks under concurrent access; read it
  single-threaded (one in-flight NSDP request at a time) against real
  hardware.

## G2C (2026-08-20): fake page-rendering completeness -- verified shared scope boundary, not a gap

Final-confirm-audit flagged two virtual-fake renderers that visibly render
FEWER fields/lines than a real device's own committed capture, and asked
whether this is a Go-behind-Python gap or a deliberate, shared scope
boundary. Both were verified against the pinned Python reference's own
`virtual` fake; both are the SECOND case -- no fix made, documented here per
principle 5.

### G2C-1 -- `virtual/web_m4300.go` `RenderM4300PortStatistics`

The real captured fixture `webui/testdata/http/m4300_portstats.html`
carries 13 per-port data columns under `xid=1_1_*` (packets/errors/
collisions/link-flap/link-down counters plus four *rate* columns) and a
DIFFERENT, unrelated pair of `1_2_1`/`1_2_2` cells (a hidden unit-index/
"Physical" filter row, not per-port data at all). The Go fake instead
projects exactly 6 fields per port under `xid=1_2_1`/`1_2_2`/`1_3_1..4`
(`baseinterfaceListing_Interfaces`, `baseport_ifIndex`,
`basePortStats_TotalFramesRx/Tx`, `basePortStats_TotalErrorFramesRx/Tx`) --
a real xid-numbering mismatch against the fixture, and roughly 10 fewer
columns.

This is harmless: `webui/parse_m4300.go`'s `ParseM4300Stats` keys every cell
by its trailing HTML-comment FIELD NAME (`r["basePortStats_TotalFramesRx"]`
etc.), never by the numeric `xid`, and consumes only those same 6 field
names -- `model.PortStats` has no fields for the other ~10 real columns
(rate/collision/link-flap counters) at all, so there is nowhere for them to
land even if rendered.

Checked against the pin: `virtual/web_m4300.py`'s `render_port_statistics`
(pin b26eb1f) emits the IDENTICAL 6 fields under the IDENTICAL non-hardware
`1_2_1`/`1_2_2`/`1_3_1..4` xid scheme -- byte-for-byte the same field
selection as the Go port, including its own docstring calling out that this
page has "no octets" (frames only). This is a deliberate, shared,
reader-relevant SUBSET both fakes have always rendered, not a Go regression
introduced by the port. No fix made; a brief in-code comment was added to
`RenderM4300PortStatistics` recording this citation.

### G2C-2 -- `virtual/cliface_render.go` `renderInterfaceCounters`

The real captured fixture
`fastpath/testdata/cli/m4300_24x_show_interface_ethernet_1_0_1.txt`
(`show interface ethernet 1/0/1`) carries ~80 labelled counter lines. The Go
fake renders exactly 7: the 6 counters `fastpath/parse.go`'s
`parseInterfaceCounters` actually reads
(`Total/Unicast Packets Received/Transmitted (Octets)`, `Total Packets
Received with MAC Errors`, `Total Transmit Errors`) plus a fixed "Time
Since Counters Last Cleared" line for CLI-shape fidelity. `model.PortStats`
has exactly 6 counter fields (`RxBytes`/`TxBytes`/`RxPackets`/`TxPackets`/
`RxErrors`/`TxErrors`) -- there is no field to hold any of the other ~73
real lines (per-octet-size histograms, multicast/broadcast counts, STP/
GVRP/GMRP/EAPOL counters, rate-per-second columns, etc.), so rendering them
would be behaviorally dead data.

Checked against the pin: `virtual/cli_fastpath.py`'s
`render_interface_counters` (pin b26eb1f) emits the IDENTICAL 7 lines, in
the same order, with the same labels -- byte-for-byte the same reduced set
the Go port already matches. Not a Go regression; a shared scope boundary.
No fix made; a brief in-code comment was added to `renderInterfaceCounters`
recording this citation.

### Verdict

Both G2C-1 and G2C-2 are deliberate, SHARED, behaviorally-faithful
fake-rendering scope boundaries: each fake serves exactly the fields its
own reader keys on, real hardware's extra columns/lines are library-ignored
(no `model` field exists to receive them), and the Python reference
implementation's fake has always rendered the identical reduced set. The
real-hardware captures already committed under `webui/testdata/http/` and
`fastpath/testdata/cli/` remain available if full byte-fidelity rendering
is ever wanted for a future slice; nothing here blocks it, and nothing here
manufactures fields no reader consumes.

## HW-1 (2026-07-31): gs110emx HTTP get_vlans fails on live firmware
- **Host/firmware:** gs110emx @ 10.1.5.25, br-net; web login via GAMBIT with a
  gdoc2netcfg-resolved password.
- **What worked:** HTTP login + `GetPorts` over HTTP returned real port data —
  validates the GAMBIT login, net/http transport, and the GS110EMX port parser
  against real silicon.
- **What failed:** `GetVLANs` over HTTP →
  `"8021qMembe.cgi: expected a hiddenMem input with the per-port wire codes,
  found none: unexpected page"`.
- **Root cause (fixed 2026-12-30):** the request was wrong, not the page or the
  parser. The reader posted `vlanIdSel` equal to the VLAN it wanted, which the
  firmware takes as the page's Apply; with nothing to apply it answers an empty
  body. `vlanIdSel` must name the VLAN currently on screen. The Python library
  had the same bug (its issue #16), and measured the rule on three units, all
  firmware 1.0.2.8. Earlier versions of this note blamed a missing `hiddenMem`
  input and then a shortage of captures; both were wrong.
- **Why tests missed it:** the fake switch and the unit test both answered any
  request with a full page. The fake now refuses what the switch refuses, and
  its pages are compared byte for byte with captures of all 12 VLANs.
- **Still to do:** the Go fix has not been run against a real switch.

## SAVE-1 (2026-12-12): saving the configuration over SNMP
- **Switches:** one GSM7252PS and one S3300, asked with net-snmp's `snmpset`,
  not with this library.
- **Before:** `agentSaveConfig.0` read 2 and `agentSaveConfigStatus.0` read 3
  (complete).
- **Seen:** both accepted a SET of `agentSaveConfig.0` to 1. The status then read
  3, 2 (in process), 3. It read 2 for about 5.8 s on the GSM7252PS and for 0.4 to
  0.9 s on the S3300.
- **Not shown:** nobody compared the startup configuration or restarted a switch.
  `SaveConfig` itself has not been run on a real switch.
- **Source:** the comments in `snmp/saveconfig.go`, which give the OIDs. The raw
  output is not in this repository.

## TRUNK-1 (open): a port's switchport mode over the command line
- **Why it matters:** a PVID or VLAN membership write over SSH or telnet puts a port
  in general mode, which can cut off the network behind a trunk. The library refuses
  that without force, but has to guess which ports are trunks (`guardTrunk` in
  `fastpath/writer.go`).
- **Known:** `show running-config interface <port>` was used on the M4300-24X
  (10.1.5.13) in July 2026, and prints a `switchport mode access` or `trunk` line
  there. Ports 1 to 8 of the M4300-16X, which are in general mode, have no mode line.
  This is written in comments (`cli_write.py` in the Python library,
  `virtual/seed.go` here). No output was saved, so nothing parses it yet.
- **Capture needed:** the whole output of that command for
  - one trunk, one access and one general port of an M4300
  - the uplinks of the S3300, ports `1/xg49` to `1/xg52`. They are tagged in VLANs 5
    and 121 and two lead to other switches, but ingress filtering is off on them.

  Remove any secrets before committing it.
- **Capture needed too:** one `show vlan <id>` page of the S3300. The guard needs a row
  for the port on every page, and assumes that the S3300 lists all ports.
- **Also worth reading:** `show vlan port all` before and after a trunk port enters
  general mode, on a port that is not in use, to see whether ingress filtering goes off.

## SERVICES-1 (open): turning HTTP, HTTPS, SSH and telnet on and off
- **State:** `SetService` was written from NETGEAR's manuals. Nobody has recorded what
  a switch answers, so the fake follows the manuals too. The certificate deployment
  sends the HTTPS pair as well.
- **Commands**, all in privileged mode, not in configuration mode; `no` before one
  turns the service off: `ip http server`, `ip http secure-server`,
  `ip ssh server enable`, `ip telnet server enable`.

  | Model | Manual | Our switch |
  |---|---|---|
  | GSM7252PS | 202-11054-02 (November 2012), version 10.0 | 10.0.0.53 |
  | M4300-24X | 202-11997-09 (March 2026), 12.0.15 and earlier | 12.0.13.8 |
  | M4300-16X | the same | 12.0.19.15, newer than the manual |
  | S3300 (gsm7228ps) | none found | unsupported until recorded |

  The M4300 manual is at
  <https://www.downloads.netgear.com/files/GDC/M4300/M4300-M4300-96X_CLI_EN.pdf>. The
  HTTP, HTTPS and SSH commands for version 10.0 were read in the archived manual only,
  by one person.
- **The only evidence from a switch:** the Python project's notes
  (`2026-08-02-snmp-surface-findings.md`) say that `ip http secure-server` was in the
  running configuration of a real M4300-24X.

- **The manuals say** that turning telnet off ends all telnet sessions. For SSH the
  M4300 manual says that open sessions go on, but under the command that turns it on.
- **SNMP:** neither manual has a command that turns it on or off, so it is unsupported.
- **"Allow New Telnet Sessions"** is a line of `show telnetcon` in both manuals. The
  lines kept of our captures do not have it, but those are excerpts. Without it the
  library counts telnet as a way in and says that it is not known.
- **Lines that say that nobody gets in**, for the check before a service goes off:

  | Page | Line | Evidence |
  |---|---|---|
  | `show ip ssh` | Max SSH Sessions Allowed | captured with 5; 0 from the manual |
  | `show ip ssh` | Keys Present | manual; web pages show "Both" and know "None" |
  | `show telnetcon` | Maximum Number of Remote Connection Sessions | manual, also for 0 |
  | `show ip http` | Maximum Allowable HTTP Sessions, and HTTPS | manual; 0 is ASSUMED to let nobody in |
  | `show ip http` | Certificate Present | manual |

  The words for "no" are ASSUMED, except telnet's. A missing line counts as a way in,
  and so does an unknown word, with a warning.
- **Two callers at once:** the check and the command are two steps. Two that turn off
  each other's service at the same moment can close every way in without force. The
  library cannot prevent it.
- **To record** on a spare switch with a serial console, on a GSM7252PS and one M4300,
  and if possible the M4300-16X and an S3300. `<command> ?` is not a safe way to look.
  Note the firmware, and remove secrets:
  1. All of `show ip http`, `show telnetcon` and `show ip ssh`, with everything on.
  2. In privileged mode, for each service: off, show, on, show. Record questions,
     messages, delays, and the word for "off".
  3. The same commands in configuration mode.
  4. Off twice and on twice.
  5. `no ip ssh server enable` with an SSH session open: does it go on, and is a new
     one refused? The same for telnet, from inside a telnet session.
  6. With a web login open, HTTP off, then HTTPS off: does the login end, and does HTTP
     redirect to HTTPS?
  7. HTTPS on without a certificate, and SSH on without host keys: the message, the
     state, and the "Certificate Present" and "Keys Present" lines.
  8. `no transport input telnet` under `line telnet`: which line of `show telnetcon`
     changes?
  9. Change a service, restart without saving, and read it. Then the same with saving.
  10. S3300: whether it has each command, and its three pages.
  11. SNMP: `show snmp-server` on an M4300, and whether SNMP stops once every community
      is deleted.

## PRESENTED-1 (open): the HTTPS certificate and the SSH host key

`gngsw https-certificate` and `gngsw ssh-host-key` were never run against a switch.
Both only connect and hang up. To record from each model: the output of both, the
result of `https-certificate` with HTTPS off, and whether a GSM7252PS or S3300 can
speak TLS 1.0 or only SSL 3, which this library does not have. Known so far:

- The web pages of the GSM7252PS and S3300 offer SSL 3 and TLS 1; that of the
  M4300-24X offers TLS 1.0 to 1.2. For the M4300-16X and GS728TPP it is assumed that
  they speak 1.0 to 1.2.
- HTTPS is on port 443 of the GSM7252PS and M4300-24X, measured, and on that of the
  S3300 and GS728TPP according to their manuals. The M4300-16X has it on 49152.
- That a switch makes a certificate with 1024 bits for itself is from the manuals.

## CERT-1 (open): uploading certificates

No upload was recorded in full on any model. To record on a spare switch, with a made-up
certificate: one SCP run on each FASTPATH model, with a good file and with one whose key
does not fit, and on the S3300 and GS728TPP one upload with HTTPS on and one with it
off. Each time what `gngsw https-certificate` shows before and after, and how long the
new certificate takes to appear.

- NETGEAR's manuals for the S3300 and GS728TPP say that a certificate can be loaded only
  while HTTPS is off. The library does not check that; the documentation says so.
- NETGEAR's notes for the GS728TPPv2 firmware 6.0.10.23 say that it fixes failing
  certificate uploads. The switch that was looked at has 6.0.1.30.

## POE-1 (2026-12-30): what is not known about PoE
The fields come from saved pages, command output and SNMP walks; no code here has
run against a real switch. Still open:
- **GS728TPP budget unit:** its `pethMainPseTable` gives 384 and 10 without a unit.
  Watts is inferred, so `PowerUnitConfirmed` is false.
- **GS728TPP power limit:** taken as milliwatts because its page accepts 0 to
  30000.
- **Priority over SNMP:** only code 4 (low) has been seen on the FASTPATH
  switches.
- **A port with PoE off:** no command output shows one, and over SNMP only a
  GSM7252PS did, with a power row. What the others give for its power is not
  known ("N/A", "-" or no row are possible).
- **A power that is not a number:** nil for a port with PoE off, and an error for
  one with PoE on. An empty cell is nil either way: no capture shows one, and it
  says only that the switch gave no value. Over SNMP a FASTPATH switch has a power
  row for every port that is on, so there a missing row is an error. A write reads
  no power at all.
- **Stacks, and a power supply that is off or faulty:** never captured.
- **Budget pages:** none saved from the M4300-16X (nor its `show poe`) or the
  GS728TPP. The GS305EP's two PoE pages, below, have no budget.

### The GS305EP's PoE pages
We have never saved a page of a GS305EP. Until December 2026 this library read an
invented one, and could not have read a real one. It now follows the pages of a
real GS305EP and GS308EPP in the ntgrrc project (`webui/testdata/http/ntgrrc`),
whose firmware is not recorded. Its README names V1.0.0.8 and V1.0.0.10 as tested
on the "GS305EP(P)", so they may have been a GS305EPP's. The pages of a GS308EP and
GS308EPP in py-netgear-plus have the same shape, and that program reads the power in
watts too.

- **Seen on those pages:** the states Delivering Power, Searching and Disabled; the
  power; the class; priority Low; mode 802.3at; limit type User; detection type
  IEEE 802.
- **From Netgear's manual, or from what those two programs send:** the other words;
  that IEEE 802 is 4-point detection; the requests; that `SUCCESS` is the whole
  answer to one that worked.
- **A PoE change carries every setting of the port.** This library sent fixed
  values, so switching PoE could change the priority, mode, limit type and
  detection. It now sends back what the page has, as ntgrrc does, and checks it.
- **`DISCONNECT_TYP`:** the GS305EP page has no such setting. ntgrrc then sends the
  field empty, and so does this library. If the switch has the setting and does not
  show it, that might change it, and reading the page back would not tell.
  py-netgear-plus sends 2 (Disable), and leaves out the power limit.
- **Settings that the switch could not read:** port 7 of the GS308EP has the
  number 0 for each choice, no word for the detection type, and "Get Value Fault"
  for longer detection. 0 also stands for 802.3af and for the limit type None, which
  the page then shows.
  `SetPoE` refuses such a port, because it would write those values, and `GetPoE`
  reports no configuration for it. No other captured port is like that, on or off,
  and none of the GS305EP's.
- **To settle on a real switch:** save both pages, switch PoE off and on on a port
  whose settings are not the default ones, save them again, then power-cycle the
  port. Note each answer, the firmware, and what a refused change answers. See
  whether the switch has a longer detection setting, in the page or in a saved
  configuration, and whether the empty `DISCONNECT_TYP` changes it. With the limit
  type Class, see whether the limit shown changes with the device.

## VLAN-1 (2026-12-30): creating and deleting VLANs on the GSM7252PS's web page

Measured by the Python project (its #41). This library sends the same requests, but
has not sent them to a real switch.

- **The page** (`webui/testdata/http/gsm7252ps_vlan_configuration_live.html`) is
  from 10.1.5.22. `gsm7252ps_vlan_submitted_forms.json` has what it sends when its
  buttons are pressed in a browser with the switch's own scripts.
- **The live run** was on 10.1.5.23 (firmware 10.0.0.53, 102 VLANs): VLAN 4001 was
  created and deleted, twice. `gsm7252ps_vlan_live_write.json` has the requests and
  the replies. The new VLAN was Static, had no member and every untagged bit. SNMP
  showed no change to other VLANs, PVIDs, port state, descriptions and PoE state. One
  write took 8 to 18 s.
- **Not measured:** how the switch refuses, a blank name, deleting a VLAN that has
  ports, deleting VLAN 1, and which VLAN goes if the table changes between the read
  and the delete (the request names both the row and the number).
- **Other models.** The gsm7228ps and both M4300s have such a page too, but it was
  never saved, so the library refuses. It would take the HTML of the page while
  logged in, and from the M4300-16X two scripts.
