# Live-Hardware Findings (principle 5 reconciliation backlog)

Divergences observed between the Go library and real switches during opt-in
hardware smokes. Each must be resolved (fix the code, or fix the mock+seed to
match the device and re-capture) before the completion audit. Per principle 4,
resolution requires captured device output, not a guess.

Most of what is asked for below under "To record" and only needs reading is recorded by
`gngsw record`, see [recording.md](recording.md). "Reading only" has an exception over the
web: every web login makes the S3300 save its running configuration, and whether other
models do so is not known.

## Wishes (2026-12-31): recordings and trials that would settle the most

Only what the sections below do not ask for already, and where to find the rest.

**`gngsw record` makes these now,** by reading only:

- S3300: `show poe port configuration all`, with `--backend telnet`. With `--port N` also what
  TRUNK-1 asks for.
- S3300, with `--backend http`: the pages of HTTPS and telnet. The Python project has seen both,
  but not kept them.
- M4300-24X and M4300-16X, with `--backend http`: the page that creates VLANs, and of the -16X
  the page with the PoE budget. Both addresses are guesses.
- M4300-16X, with `--backend http`: `/v1/portPvidConfiguration.html` with the scripts it needs
  (PVID-1), and the system information page, for the host name.
- GSM7252PS, S3300 and both M4300s, with `--backend http`: the pages of the four services
  and the scripts that make their forms (SERVICES-1).
- GS110EMX, with `--backend http`: `/function.js` (PORT-2), and its port page with a link of
  2.5 or 5 Gbit/s (PORT-1).
- GS105PE, with `--backend http`: `/plus_utility.cgi`, the page with the setting for NSDP, at a
  guessed address (NSDP-1). GS110EMX: `/frame.js` and `/script.js`, which may name that page.

**It does not make these yet:**

- M4300s: the page Switching > Ports > Port Description, and Security > Access > SSH > Host Keys
  Management (KEYS-1).
- S3300: the page Security > Access > HTTPS > Certificate Management.
- GS110EMX: the page System > Management > Discovery and Management; GS305EP: the page SETTINGS >
  SWITCH DISCOVERY (NSDP-1). Their addresses are not known.
- SNMP walks of the vendor's tables for SSH and HTTPS, `1.3.6.1.4.1.4526.10.11.1` and
  `.11.2`, and `.10.1.2.18`; on the S3300 below `4526.11`. The MIB has them; searches on an S3300 and
  an M4300-24X found no sign of them.
- Everything about SNMP communities (SNMP-1), because it holds secrets.

**A trial on a real switch is missing,** and until then:

| What | State | Section |
|---|---|---|
| VLANs on the GS110EMX's web page | refused | VLAN-2 |
| creating and deleting VLANs on the S3300's web page | refused | VLAN-3 |
| the PVID on the web pages of the S3300 and M4300-24X | refused | PVID-1 |
| turning services on and off | enabled, with a caveat | SERVICES-1 |
| creating and deleting SSH host keys, and copying one of your own | enabled, with a caveat | KEYS-1 |
| creating and deleting the HTTPS certificate on the switch | enabled, with a caveat | CERT-1 |
| changing SNMP communities | enabled, with a caveat | SNMP-1 |
| the PoE configuration; on the GS728TPP one port with medium and one with high | enabled, with a caveat | POE-2 |
| the management address on the GS110EMX's web page | enabled, with a caveat | MGMT-1 |
| whether NSDP is on, and turning it on and off | refused | NSDP-1 |

The fourth to seventh can lock everybody out, so they need a spare switch with a serial console.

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

(Since December 2026 the kind of an ID decides, in the fake and in
`snmp/parse.go`, see LLDP-1. `isMACShapedLLDPID` is only for a neighbour in
the fake that names no kind, and the other helpers named here are gone.)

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

**Out of date since December 2026:** `model.PortStats` has more counters now (see
STATS-1), and both fakes show the columns and lines that the library reads, under the
names and numbers of the captures.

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

## SAVE-2 (open): saving the configuration with `write memory`
- **State:** `SaveConfig` sends it over SSH, telnet and the console on the GSM7252PS, M4300-24X and
  M4300-16X, and over the last two on the S3300. It was never run on a real switch, and nobody
  has recorded an answer. The certificate deployment uses the same command.
- **From the manuals:** NETGEAR's command line manuals for version 10.0 (GSM7252PS) and
  12.0 (M4300) have `write memory`: it does the same as `copy system:running-config
  nvram:startup-config`. The second says that it asks first, unless `confirm` follows. For
  the S3300 no such manual was found, so there the command itself is ASSUMED.
- **From a program used on real switches:** how the question is answered, on all but the
  S3300: the "y" goes with the command on the GSM7252PS, and after the question on the others.
- **REPORTED** by owners of an M4100 in NETGEAR's forum
  ([1](https://community.netgear.com/discussions/business-managed-switches/m4100-will-not-write-to-memory/1656851),
  [2](https://community.netgear.com/discussions/business-managed-switches/m4100-12gf-firmware/1285609),
  read as quoted by a search engine, since the pages refused to load): "Config file
  'startup-config' created successfully", then "Configuration Not Saved!", and the
  changes were gone after a restart. So the first line alone shows nothing.
- **ASSUMED:** "Configuration Saved!" after a save that worked. Only a line with that and
  nothing else counts, but dots may come before it. If the switch says more afterwards, or
  something before it that sounds like a failure, the save is not confirmed, and the
  certificate deployment says NOT KNOWN. Any other answer gives an error that says NOT KNOWN, whatever the log says;
  so does the certificate deployment.
- **ASSUMED:** the words of the question. The library answers "y" once, and only if the
  question is whether to save, such as "Are you sure you want to save? (y/n)", which the fake
  switches of this project and the Python one ask. It leaves any other open and quotes it,
  and also one with a word such as "erase", "overwrite" or "reboot" in it or before it.
- **What confirms a save:** only a new "Configuration propagation successful for config
  type 0" in `show logging buffered`. It was seen on an S3300, for the saves of web logins
  (WEB-2). Whether `write memory` logs it, and whether other models do, is not known, so
  on those a save is reported as not confirmed.
- **Looked at and not used:** the header of `show startup-config` has a time, but the rest
  of that output can hold passwords, and a GSM7252PS has no such command. `dir` lists files
  with a time, but the example in the M4300 manual does not show the saved configuration.
- **Over the web:** the M4300 user manual has *Maintenance > Save Config*, with a check box
  and Apply, and an auto save mode. The S3300 manual says that changes are saved by
  themselves. No capture that we have shows a page with a save form.
- **To record** on a spare GSM7252PS, S3300 and M4300: a raw session with `write memory`,
  with its question and answer, with the end of `show logging buffered` before and after, and how long it takes. If the
  switch says nothing for 20 seconds, the library stops waiting and says NOT KNOWN. Then
  restart the switch and check that a harmless change, such as a port's description, is
  still there.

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
  and so does an unknown word, with a warning. If the call itself goes over SSH, the
  switch has a host key whatever it says, and the library only warns.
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

**Over the web,** `SetService` does not exist: what the pages send is not known. The library
reads the state there (`GetServices`), from pages captured on 2026-08-03:

| Page | GSM7252PS | M4300-24X | M4300-16X | S3300 |
|---|---|---|---|---|
| `httpConfiguration.html` | captured; APPLY is `v_2_1_2` | captured, another kind of form: `httpAdmin` posted to `httpConfiguration_rw.html` | never captured | captured, has no switch for HTTP |
| `httpsConfiguration.html` | captured; `v_2_1_2` | captured, `sslAdmin`, the same kind | never captured | seen, not kept |
| `sshConfiguration.html` | captured; `v_2_6_2` | captured; `v_2_6_2` | never captured | not there (404) |
| `telnet.html` | captured; `v_4_5_2` | captured; `v_4_5_2` | never captured | seen, not kept |

- **Missing:** what APPLY sends, and what the switch answers. No form of this kind, without a
  table, was ever recorded from any of these switches, `SetMgmtIP` included. Each page also
  has the time limits, the number of sessions and the login lists, which a wrong request
  would change too. On the M4300-24X both buttons of the switch are greyed out, `httpAdmin` on the
  HTTP page and `sslAdmin` on the HTTPS page. As long as they are, a browser sends neither. But
  `http_init_controls()` and `https_init_controls()` run when the page opens and may enable
  them. Step 2 shows it.
- **Step 1, reading only.** `gngsw --backend http record DIR` on each model fetches the four
  pages (on the S3300 three, as it has none for SSH) and the scripts in one login. On the S3300 a
  web login saves the configuration, so look for unsaved changes first and do it once. The scripts
  alone need no login: the Python project got them with plain GETs on 2026-12-30. They are
  NETGEAR's, so keep them out of the repository and note path, size, date and SHA-256, as
  `fastpath_vlan_scripts.json` does there.

  `web.jsonl` has size and SHA-256 of each script as the switch sent it. The file beside it can
  differ: what looks like a secret is replaced, and in a script that is mostly plain code, such as
  `var passwordField = "pwd"`. `SUMMARY.txt` counts these as "value in a script". A script that was
  changed may behave differently in step 2, so compare the SHA-256 of each file with the recorded
  one, and get those that differ, or have none, with a plain GET.
- **Step 2, without a switch.** Open a saved page with its scripts in a browser, choose Disable,
  press APPLY, and save every field that would be sent and the address. Then the same with Enable,
  and with APPLY and nothing changed. This gives the request. **The browser must not reach the
  switch,** or this is step 3. All of these, as `tests/browser_vlan_forms.py` in the Python
  project does it for VLANs:
  - Open the page as a file from the disk, not from the switch's address, with the scripts put
    into it, so that nothing is loaded.
  - Unplug the network, or give the browser a proxy that does not exist
    (`--proxy-server=127.0.0.1:9`), and a new, empty profile without the switch's cookies.
  - Before the page's scripts run, replace `HTMLFormElement.prototype.submit` by a function that
    only notes the fields, and stop every `submit` event with `preventDefault()`.

  A script that could not be had needs a stand-in, as `STUBS` in that file. `range_type.js` does,
  whose address is not known, and on the GSM7252PS and S3300 perhaps the helpers, whose
  addresses are guesses. Say with the result which were replaced.
- **Step 3, changes, on a spare switch** with a serial console logged in, and only with the
  owner's yes. Save `show running-config` and note the firmware. Do not save the
  configuration in between, but **do not rely on a restart to bring it all back**: whether APPLY
  saves is not known, nor whether a web login does (on the S3300 it does). Have the way back ready
  before you begin: the console commands above that turn each service on, or a saved
  configuration that you know how to load. Have the browser's network log on ("Preserve log") and save it
  as a HAR file: the form, the whole reply, its headers and the time it took. Take passwords
  and cookies out. **Never turn off the service that the browser itself uses.** In this order,
  each time off, read all four pages, on, read them again, and stop at the first surprise:
  1. Telnet, from the web over HTTPS (or HTTP). In `telnet.html` that is "Telnet Server Admin
     Mode" under the inbound sessions, not "Allow new telnet sessions" and not the outbound part.
  2. SSH, with the serial console still logged in. Before, note "Keys Present".
  3. HTTP, with the browser on HTTPS. Try first that a new login over HTTPS works.
  4. HTTPS, with the browser on HTTP, and only after HTTP is on again and a login over it works.
  5. Once more telnet to what it is already, and telnet off twice: what does the switch say?
  6. A refused value: SSH on without host keys, on the spare switch only.
- **To compare after each change:** every other field of the four pages, and `show ip http`,
  `show telnetcon` and `show ip ssh` on the console. Then `show running-config` once more.
- **To know as well:** whether APPLY saves the configuration by itself, and whether open
  sessions go on.

## PRESENTED-1 (open): the HTTPS certificate and the SSH host key

`gngsw https-certificate` and `gngsw ssh-host-key` were never run against a switch.
Both only connect and hang up. To record from each model: the output of both, the
result of `https-certificate` with HTTPS off, and whether a GSM7252PS or S3300 can
speak TLS 1.0 or only SSL 3, which this library does not have. Known so far:

- The web page of the GSM7252PS offers SSL 3 and TLS 1; that of the M4300-24X shows a
  fixed "TLS Version 1.2". No such page of the others was captured. ASSUMED: the S3300
  is like the GSM7252PS, the M4300-16X like the M4300-24X, and the GS728TPP speaks 1.0
  to 1.2.
- HTTPS is on port 443 of the GSM7252PS and M4300-24X, measured, and on that of the
  S3300 and GS728TPP according to their manuals. The M4300-16X has it on 49152.
- That a switch makes a certificate with 1024 bits for itself is from the manuals.
- SSH 1 is not supported. A server that says "SSH-1.5" and then waits looks like one
  that does not answer: `ssh-host-key` ends after 20 s with "the time ran out".
- NOT KNOWN, and it decides how much work a pinned key or certificate is: whether they
  stay the same after a restart, a firmware update and a reset to factory settings, and
  whether the M4300-16X makes a new certificate each time HTTPS is turned on. To record:
  both outputs before and after each.

## CERT-1 (open): the HTTPS certificate that the switch makes itself

Nothing here was run against a switch, and neither repository has a capture of it: the lines
kept of `show ip http` do not include those about the certificate.

FROM THE MANUALS: 202-11054-02 (page 651) for the GSM7252PS, version 10.0, and for the M4300s
202-11814-02 (June 2018, page 79), version 12.0.6. That is an older edition than the one that
SERVICES-1 cites; whether the newer one says the same was not looked at.

- **Commands**, in configuration mode: `crypto certificate generate`, and `no` before it
  deletes the certificate files, "regardless of whether they are self-signed or downloaded".
- **What it makes:** an RSA key of 1024 bits, 365 days, and as common name the lowest IP
  address of the switch. So uploading one of your own is better, which help and warnings say.
- **`show ip http`:** "Certificate Present" and "Certificate Generation in Progress". The
  manuals give no words for either. The library takes yes, true and present, and no, false,
  not present and none, all ASSUMED. Any other word, and a missing line, is "not known".
- **HTTPS on or off:** the user manual of the M4300 wants it off for downloading a
  certificate to the switch, and says that it can be turned on only if there is one. Of
  generating and deleting it says nothing. So with HTTPS on the library wants force to
  generate one. To delete one always needs it, since it cannot be brought back.
- **A certificate that is there:** that it is replaced is ASSUMED. For the host keys the
  manuals say so, for this they do not. The library wants force, and calls the new one done
  only if the switch was seen at work and did not answer with what looks like a refusal,
  such as "% Generation failed". Even then a warning says that only another fingerprint
  proves it. The library does not compare them itself: whether a running web server takes the
  new certificate at once is not known, so the same fingerprint would show nothing. A switch that is quicker than the first look
  gives "NOT KNOWN", so deleting first is what it advises.
- **Stacks:** NETGEAR's notes for the M4300 firmware 12.0.19.24 name certificates as well, see
  KEYS-1.
- **On the web:** the user manual of the M4300 (page 509 to 512) has it under Security, Access,
  HTTPS, Certificate Management, with None, Generate and Delete. The page was never captured,
  so this is known and not implemented.
- **ASSUMED:** that the dates come from the switch's clock.
- **NOT KNOWN:** whether the switch asks anything, how long it takes, whether it must be
  saved, and whether a running web server takes the new certificate at once.

To record with a command that only shows something, on each model: all of `show ip http`.

On a spare switch with a serial console, never on a stack:
1. HTTPS off, delete the certificate, `show ip http`, generate, and show every second until
   it is there: the words for yes and no, messages, questions, delay.
2. Generate again over the one that is there.
3. HTTPS on, then `gngsw https-certificate`: bits, days, name, and whether the first day is
   that of the switch's clock. Again with a clock that was never set.
4. Restart without saving, and look whether it is the same certificate.
5. Generate and delete with HTTPS on, looking with `gngsw https-certificate` after each.
6. `ip http secure-server` without a certificate.

## HTTPS-1 (open): the web UI over HTTPS on request

`WithHTTPS(true)`, `gngsw --https` and `https.use = true` make the web backend use HTTPS on
the GSM7252PS, S3300 and M4300-24X. No login over it was ever made on a real one.

- **Measured:** something answers HTTPS on port 443 of the GSM7252PS and M4300-24X. On the
  M4300-16X, over HTTPS: the cookie is called SIDSSL, and a form without an `Origin` header
  gets 403.
- **From a captured page:** the GSM7252PS offers SSL 3 and TLS 1, the M4300-24X "TLS Version 1.2".
- **From the manual:** the S3300 has HTTPS on port 443, off until it is turned on, with SSL 3 and
  TLS 1.
- **ASSUMED:** pages, forms and login are those of plain HTTP; the cookie is SID or SIDSSL (both are
  accepted); a login to the S3300 saves the configuration here too; the M4300-24X has a
  cipher that Go offers by default, so not only RSA key exchange; a form to it needs an `Origin`
  header, as on the M4300-16X, so it is sent; the GSM7252PS and S3300 need neither that nor a
  `Referer`, as over HTTP, so none is sent there. If a login gets 403, look at this first.
- A switch with only SSL 3 cannot be reached. No logout is known, as over HTTP.

To record from each model, with HTTPS on: `gngsw https-certificate`, which shows the version of
TLS, then `gngsw --https --backend http record DIR` and the same with `ports`. If one fails, its
error. Also of use: the name of the cookie in a browser, whether port 80 redirects to HTTPS and
the other way round, how long `ports` takes compared with plain HTTP (every request makes a
new connection, and an old switch is slow at that), and whether a web login survives when HTTP
is turned off.

## KEYS-1 (open): SSH host keys, and logging in with a key

Nothing here was run against a supported switch. "Excerpt" is what a web search showed of a post on
community.netgear.com, which does not let programs read its pages.

### Which host keys a switch has

| What | Evidence |
|---|---|
| Web page: "Keys Present", field `1_7_1` | captured on a GSM7252PS and an M4300-24X, both "Both" |
| its words DSA, RSA, Both, None | in the script of the M4300's page |
| `show ip ssh`: "Keys Present", "Key Generation In Progress", "SSH Sessions Currently Active" | both manuals; the kept lines of our captures do not have them |
| "Keys Present" is empty if there is none | excerpt, an M4100. So the library takes an empty line for "not known", and only the word None for none |
| Size and fingerprint | on no page or command that was found; only by connecting, see PRESENTED-1 |
| Over SNMP | not on any switch that was looked at. NETGEAR's MIB has objects below `1.3.6.1.4.1.4526.10.11.2` (6 keys present, 7 being generated, 8 and 9 generate or delete) |

ASSUMED: the M4300-16X has the same page as the M4300-24X. For the S3300 no SSH server is
known, so it is refused.

### Generating and deleting one

- **Commands**, in configuration mode: `crypto key generate rsa`, `crypto key generate
  dsa`, and `no` before either deletes the key. FROM THE MANUALS that SERVICES-1 lists:
  the one for the GSM7252PS names that model on its title page. Both say that generating
  overwrites a key that is there.
- **SSH must be off, without open sessions:** only the web user manual of the M4300 says
  so, and only of generating and downloading keys. The library asks for it on all three
  models, and for deleting too. So it works over telnet or a console only.
- **On the web:** that manual has a page "Host Keys Management" with None, Generate and
  Delete for each type. It was never captured. The captured SSH pages show the keys and
  have no control for them, so this is known and not implemented.
- **Stacks:** NETGEAR's notes for the M4300 firmware 12.0.19.24
  (<https://kb.netgear.com/000070974>, CE-7606) say that generating HTTPS certificates or
  SSH host keys on a stack could make it unstable, up to a traffic storm that made the
  switch unreachable. Which versions have the fault is not said; ours have 12.0.13.8 and
  12.0.19.15. With more than one unit in `show port all` the library wants force.
- **Questions:** Dell's switches with related firmware ask whether to overwrite a key.
  NETGEAR's manuals show no question. The library answers none and sends nothing more on
  that session. But it ends each line with CR LF, and a switch that takes the LF for
  another Enter could take it for an answer. On a serial console the question stays open,
  and the next Enter could answer it.
- **Answers:** text that is no known refusal does not end the wait for the key, since it
  may only say that the work began. It is passed on as a warning. Text that looks like a
  refusal ends the wait at the second look, and only if no key was being made and the keys
  are as before: "%" may also begin a line about progress.
- **NOT KNOWN:** whether a new key has to be saved with the configuration (the manuals
  speak of key files, and do not say), how long it takes, and whether the switch asks
  anything.
- **1024 bits:** excerpts say that an M4300 makes RSA keys of that size and has no command
  for longer ones. This library accepts them, which a test shows. OpenSSH does so by
  default, but since 8.8 it refuses the SHA-1 signature `ssh-rsa`: if the switch has no
  other, it needs `-o HostKeyAlgorithms=+ssh-rsa`. DSA has been off in OpenSSH since 7.0
  and is gone from 10.0, and this library does not log in with it either.
### Copying one of your own

`upload_ssh_host_key_scp` sends `copy scp://USER@HOST/PATH nvram:sshkey-rsa2`. Nobody has run it
on a supported switch. What it rests on:

| What | Evidence |
|---|---|
| the command, over TFTP, SFTP, SCP or xmodem; `sshkey-rsa1` (SSH version 1) and `sshkey-dsa` besides | FROM THE MANUALS, 202-11054-02 for the GSM7252PS and 202-11814-02 for the M4300s. They say nothing more of it |
| a path of up to 160 characters and a file name of up to 31 | FROM THE MANUAL for the M4300; applied to all |
| the file is "PEM encoded" | FROM THE user manual of the M4300 (202-11865-02), pages 515 to 518; ASSUMED for the GSM7252PS |
| SSH must be off, without open sessions | the same manual, four times, for this copy; ASSUMED for the GSM7252PS |
| PEM is PKCS#1, "BEGIN RSA PRIVATE KEY", without a passphrase | INFERRED. The guide of another FASTPATH switch, the Sun Netra CP3240 (<https://docs.oracle.com/cd/E19859-01/820-3252-11/FP44ucgMGMTSecurity.html>), makes the key with `ssh-keygen -q -t rsa -N ''`, which wrote that form until OpenSSH 7.8 |
| the private key, not the public one | the same guide; an excerpt of an M4100 that answered "Key file not valid!" to a `.pub` file |
| 4096 bits work | excerpt, an M4100 with 10.0.2.21, over TFTP. A GSM7224 took such a key and then logged "host key is corrupt (did not decode)"; which form that file had is not said |
| "Host key file transfer operation completed successfully." after a question (y/n) | the same M4100 |

- **What the library takes:** RSA, 2048 to 4096 bits, only that form, with nothing else in
  the file. OpenSSH's own format and PKCS#8 are refused, with the command that converts them.
  This keeps out what may work, but a key that the switch cannot decode leaves it without SSH.
- **Not over SSH,** unlike the certificate, because of the rule above. With SSH on it needs
  force, turns SSH off, copies, turns SSH on, and compares the key that is presented.
- **No RSA1 or DSA key:** no current client uses either.
- **The words of the success** begin with "Host key". So those two words alone do not count as
  the question about the SCP server's key, here and in the copy of a certificate. What counts is
  "(yes/no", "continue connecting" with a question mark or colon after it, and a line about a
  "host key" that ends in one of these, has no line break, and is followed by nothing for a
  second. That last rule is ASSUMED, for a question in other words. It is answered once. If a
  switch asks in still other words, the copy ends as NOT KNOWN after 20 seconds, here with SSH
  off, and the error quotes the question.
- **An answer in unknown words** can be a success that nobody has recorded, such as "SSH key
  file received and stored.". So only known words of failure count as "not copied"; otherwise that
  is NOT KNOWN. SSH goes on again after both, since the switch's prompt is back.
- **SSH off is not saved.** If the copy ends as NOT KNOWN and SSH stays off, a restart should bring
  back the saved state, and a save would make SSH off permanent. ASSUMED, as for every setting
  that is not saved.
- **NOT KNOWN:** all of the dialogue on the supported switches; whether a stack is at risk, as it is
  when keys are generated; whether the switch looks at the file before it replaces the old key; whether the
  key outlasts a restart without a save ("nvram:" suggests it); whether SCP works at all
  while the switch's SSH server is off.
- **To record,** on a spare switch with a serial console: `show ip ssh` before and after; the whole
  dialogue of the copy; `show logging buffered` after `ip ssh server enable`, where related switches
  say "successfully loaded RSA2 key"; the fingerprint from `ssh-host-key`, compared with
  `ssh-keygen -l`; the same after a restart without a save; the answers to a `.pub` file, to OpenSSH's own
  format, to PKCS#8, and to a copy with SSH on. Use a key made for this, and take the SCP
  password out of the recording.

### Logging in with a key

No supported switch is known to accept one, so the library has neither a login with a key
nor an operation for the keys of users.

- Neither manual has a command or page for a user's public key. The methods of `aaa
  authentication login` are enable, line, local, none, radius and tacacs.
- Excerpts: NETGEAR's support says that the M5300 cannot do it, a thread of 2024 says the
  same of the M4100, and a feature request of August 2024 asks for it on the M4300.
- The M4350, which is not supported here, has `crypto key pubkey-chain ssh user-key`.
- **What would show the contrary** is the list of methods that an SSH server sends when it
  refuses one. `ssh -v` prints it at every login as "Authentications that can continue:".
  If it has "publickey", the switch may accept a key. Go's SSH client does not show the
  list, but it asks for a key only if "publickey" is in it, so a callback without keys
  would tell. That is not built.

### To record

With commands that only show something, on each model:
1. all of `show ip ssh`;
2. the "Authentications that can continue:" lines of `ssh -v`;
3. `gngsw ssh-host-key`, for the type and size of the key;
4. an SNMP walk of `1.3.6.1.4.1.4526.10.11.2`.

On a spare switch with a serial console, never on a stack:
1. SSH off, delete the RSA key, show, generate it, and show every second until it is
   there: messages, questions, delay, and the words for no key.
2. Restart without saving, and see whether the key is still the new one.
3. The same commands with SSH on.
4. SSH on without any key.
5. The page "Host Keys Management", and what it sends for Generate and Delete.

## CERT-1 (open): uploading certificates

No upload was recorded in full on any model. To record on a spare switch, with a made-up
certificate: one SCP run on each FASTPATH model, with a good file and with one whose key
does not fit, and on the S3300 and GS728TPP one upload with HTTPS on and one with it
off. Each time what `gngsw https-certificate` shows before and after, and how long the
new certificate takes to appear.

- NETGEAR's manuals for the S3300 and GS728TPP say that a certificate can be loaded only
  while HTTPS is off. The library does not check that; the documentation says so.
- The Python project's log says that an S3300-52X was sent a certificate by its library
  in July 2026 with HTTPS on, and answered "completed successfully". So the
  fakes take one with HTTPS on too. For the GS728TPP there is only the manual.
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
  switches. 1 critical, 2 high and 3 medium are from the PoE MIB that Netgear
  offers for the M4300, see POE-2; RFC 3621 ends at 3, low. The GS728TPP
  gives 3 for low, so it seems to follow the RFC, but it lists no names over SNMP.
- **A port with PoE off:** no command output shows one, and over SNMP only a
  GSM7252PS did, with a power row. What the others give for its power is not
  known ("N/A", "-" or no row are possible).
- **A power that is not a number:** nil for a port with PoE off, and an error for
  one with PoE on. An empty cell is nil either way: no capture shows one, and it
  says only that the switch gave no value. Over SNMP a FASTPATH switch has a power
  row for every port that is on, so there a missing row is an error. A write reads
  no power at all.
- **Stacks, and a power supply that is off or faulty:** never captured.
- **Budget pages:** none saved from the M4300-16X or the GS728TPP. The GS305EP's two
  PoE pages, below, have no budget.
- **`show poe` of the M4300-16X:** never saved. NETGEAR's manual (202-11997-09, `show
  poe`) has a sample from another switch (its host is XCM8948), with the labels of the
  GSM7252PS and the powers as bare numbers: 380 available, 342 threshold, 7 consumed. The manuals
  are no guide to units: for `show poe port info all` they say W where every switch we
  saved says mW, and our `show poe` captures print W, mW and Watts where the sample has
  nothing. So the library reports a power without a unit as not known, and
  `power_unit_confirmed` as false. A power with a unit is read. SNMP has both powers,
  measured. That the fake prints watts is ASSUMED. To settle: save `show poe`.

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
  If a page shows the setting without a value to send back, `SetPoE` refuses.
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

## POE-2 (2026-12-31): changing the PoE configuration

`SetPoEConfig` was never tried on a real switch, on any model or backend.

| Where | Settings | What it rests on |
|---|---|---|
| GSM7252PS, S3300 and M4300-16X, web | all five | the request that switches PoE on and off, which the Python project measured, with other values in it. The values are the lists of our saved pages and scripts |
| GS728TPP, web | priority | the page's own list of codes. That a request may leave out the other settings is assumed; the measured one that switches PoE does |
| GS305EP, web | all five | ntgrrc's requests. 0 (low), 3 (802.3at), 2 (user) and 2 (IEEE 802) are on its saved page beside their words, the other codes only in ntgrrc |
| GSM7252PS and M4300-16X, command line | all five, but no medium | NETGEAR's manuals alone, see below |
| GSM7252PS, S3300 and M4300-16X, SNMP | priority | `pethPsePortPowerPriority`, read-write in Netgear's MIB, whose codes are below |
| the same, SNMP, only if it is named | power limit, limit type, detection type | the text of Netgear's PoE MIB alone, see below |

Refused, with the reason in the capability table:

- **The command line of the S3300.** No manual describes its commands.
- **SNMP on the GS728TPP.** Its code 2 may be medium or high.
- **The power mode over SNMP,** see below.
- **The GS728TPP's power limit.** Its page takes 0 to 30000 without a unit, and the
  manual says up to 15.4 W.
- **NSDP** has no PoE at all.

### The command line
One command for each setting, in the configuration of the port, and `show poe port
configuration all` before and after. Our switches have 10.0.0.53 and 12.0.19.15. The
manuals:

- **GSM7252PS:** "ProSafe Managed Switch Command Line Interface (CLI) User Manual", 10.0,
  November 2012, 202-11054-02. Its cover names the GSM7252PS. Page 519 to 522: the
  commands; 521: `user-defined [<3000 - 32000>]`; 526: the samples of `show poe` and `show
  poe port configuration all`; 527: that of `show poe port info all`. Downloaded on
  2026-12-30 from
  `https://www.downloads.netgear.com/files/GDC/M5300/M5300_CLI_Manual_v10.pdf`, which may
  refuse a download (403). SHA-256 of the file:
  `1aab75049237d614f1249784110f2d92b71ac832af17d4782d5982545aead36f`.
- **M4300:** 202-11997-09 (March 2026), for 12.0.15 and earlier, page 1095 to 1104. There
  the range is 3000 to 30000, and the number has to be given.

| Setting | Command | Library's word |
|---|---|---|
| priority | `poe priority Low`, `High`, `Crit` | low, high, critical |
| mode | `no poe high-power` | Disable on the GSM7252PS, 802.3af on the M4300-16X, as over the web |
| mode | `poe high-power legacy`, `pre-dot3at`, `dot3at` | legacy, pre-802.3at, 802.3at |
| limit | `poe power limit none`, `class-based`, `user-defined MILLIWATTS` | none, class, user |
| detection | `poe detection pre-ieee`, `ieee`, `auto` | legacy only, 802.3af 4point only, 802.3af 4point and legacy |

- **From the manuals:** the commands; that `no poe high-power` leaves only 802.3af; 3000 mW
  as the lowest limit; the table's columns, watts as the unit of its limits, and four of
  its words: Low, User Defined, Disable and Auto.
- **Measured:** which detection each word means. The script of the GSM7252PS's own web page
  ties `ieee`, `auto` and `pre-ieee` to the words on the page.
- **ASSUMED:** that the table shows the other values with the words of the commands, such as
  `Crit` or `Class Based`; the format of `poe priority` on the M4300, whose manual has only
  `no poe priority`; that a port takes no limit above what `show poe port info all` calls
  its maximum.
- **What happens if the table has another word or column:** an error that quotes the word.
  Before the change the library looks at all words in the row of the port, and at those of
  the other ports in the columns that it is to change; nothing is changed then. If only the
  new value has such a word, the change was sent, and the error says that it could not be
  read back.
- **A wrong unit in the heading** makes a limit a thousand times too big or small. So nothing
  is changed if the port has the type user and a limit that is not between 3 and 100 W.
  Before a change of the limit, those of all ports have to be in that range or 0, and
  the port's maximum in that range. A new limit may replace a 0. All limits on our saved
  web pages pass: 15.4 W on a GSM7252PS, and 30 W on the other two.
- **A stored limit above the port's maximum** does not stop other changes, and a new limit
  repairs it. It is refused only where the command would send it again: the type user
  without a limit.
- **A change that takes power away** needs force: a new limit below what the port delivers
  now, or a change to `no poe high-power` above 15.4 W, the most of 802.3af. The web UI of the three managed
  switches is treated alike. The page of the GS305EP with the settings does not show
  the power, so it is not checked there.
- **If a command fails,** the rest are not sent, and none is sent again. What was set stays.
  The library reads the port once more and says how it is, or that this is not known.
- **To settle:** `show poe port configuration all` after each value of each setting, on both
  models, noting the firmware.

### More than the priority over SNMP
The table is `agentPethPsePortTable`, `.15.1.1` below the vendor root, in
NETGEAR-POWER-ETHERNET-MIB. It adds columns to the standard table of PoE ports, so its rows
have the same index: the group and the port.

**Seen on a switch: column 2 alone,** the power that a port delivers. The library has always
read it on all three models. Its rows are those of the ports, and its values are milliwatts, as on
the web pages. That is all that is known of the table: no walk of the other columns was saved,
by us or by the Python project. Public walks that were looked through (LibreNMS's test data for
Netgear, EdgeSwitch, Dell and Quanta, 2026-12-31) do not have the group either.

| Column | Meaning in the MIB | The library |
|---|---|---|
| 1 | power limit in milliwatts, read-write | written |
| 6 | limit type: dot3af(1), user(2), none(3), read-write | written: class, user, none |
| 7 | high power allowed, yes or no, read-write | read, and has to stay as it is |
| 8 | detection: none(0), legacy(1), 4-point 802.3af(2), that and legacy(3), 2-point 802.3af(4), that and legacy(5), read-write | written: 1 to 3, which the web pages offer |
| 11, 12 | lowest and highest limit in milliwatts, read-only | read: a new limit must be between them |

- **Four copies of the MIB:** the one that Netgear offers for the M4300, `fastpath_power_ethernet.my`
  in the archive named below (revision of 2 March 2018, SHA-256 `52a76185…f6415f`); one of 2007 for
  Smart switches (`Netgear-MIB` in `kcsinclair/mibs`); another of 2007 for *managed* ones (`BROADCOM/fastpath_power_ethernet.my`
  there, `ng7000managedswitch 15`, last revision 17 August 2007, SHA-256 `b6169090…f15eac`); and one of 2015 for a switch by Quanta (`mibs/quanta` in
  LibreNMS). No copy is known to be for the GSM7252PS or the S3300; by its age
  and kind the second of 2007 is nearest to the GSM7252PS. All agree on the columns 1, 7 and 8, up to the
  names in column 8. In column 6 only the one for Smart switches has no none(3).
- **Columns 11 and 12 differ.** The one for Smart switches lacks them. In the other of 2007 they are settings:
  11 is the power-up mode, ieee802dot3af(0), high-inrush(1), pre-802dot3at(2) and ieee802dot3at(3), and 12 the
  classification, bypass(0) or standard(1). A highest limit that is missing or below 3000 is therefore
  reported as a sign of such an older table, and no limit is sent. The limit type class or none and the detection type
  are changed there too, as their columns are the same.
- **The power mode is refused.** Column 7 does not say which of the modes a port has. The copy
  for Quanta has a column 13 with the modes, disable(0), legacy(1), pre-dot3at(2), dot3at(3) and
  upoe(4). The M4300's names it in its history and does not have it. In the older copy column 11 is such a
  mode, but in the M4300's it is the lowest limit, so a number there would have to be told apart first.
- **What our web pages lead one to expect** in columns 6, 1 and 8, if the firmware follows the MIB: on a
  GSM7252PS 2, 15400 and 2; on the S3300 2, 30000 and 2; on the M4300-16X 1, 30000 and 2.
- **Checked before anything is sent:** the port has the cells that are to change; every code that it shows in the
  columns 6, 7 and 8 is in the MIB. For a limit that is to count, also: the highest limit, and the stored one unless it is 0,
  are between 3 and 100 W when read as milliwatts, and the new limit is in the range that the port gives. So a table that is
  missing, and limits in another unit, give an error, and nothing is sent. **Not recognised:** a table whose columns are
  shifted or mean something else, if small numbers that would fit stand in them.
- **One request for each setting,** sent once: limit, limit type, detection, priority. The limit
  goes first, as it does not count before the type is user. A setting that the port has already is
  not sent. After each the port is read until it shows the change, for up to 5 s; if it does not,
  the rest is not sent.
- **ASSUMED:** that a port takes and shows a limit while its type is class or none. If it does
  not, the change stops there, and the port is as it was.
- **`get_poe` over SNMP does not show these settings.** It is the default backend, and values
  that nobody has compared with a page would stand there like measured ones. To add once there is a walk.
- **To settle:** a walk of `.15` below the vendor root (`gngsw record` makes one) and the PoE page of the web
  UI from the same moment, on each model, with the firmware. If they agree, `get_poe` can read the
  columns. Then, on a port with a device that may lose power, one change of each setting with `--backend snmp`,
  with the page before and after; if that works, SNMP need not be named any more (`poeTableByName` in
  `snmp/poe_config.go`).

### Not known, on any model

- **Whether a change interrupts the power of the port.** The library neither waits
  for that nor looks: read `get_poe` some seconds later.
- **What "Disable" means as the GSM7252PS's power mode.** The pages of the other two
  show 802.3af for it, and the manual says that a port with `no poe high-power` is
  802.3af only. No switch was tried. The library reads and writes the word as it is, and
  refuses 802.3af there.
- **Whether a switch changes something besides**, such as the limit when the mode
  changes. The library compares all that the page shows and reports it as an error.
- **Whether the switch answers a value out of range** with an error or changes it
  silently. The library refuses limits below 3000 mW or above the port's own maximum.
- **The highest limit on the GS305EP.** Its page shows no maximum. ntgrrc takes the
  limit that the first port has now, which is 30.0 W on its saved page. This library
  always allows up to 30 W.
- **The codes 1 to 3 of the priority over SNMP.** Only 4, low, was seen on a switch,
  on all three models. critical(1), high(2), medium(3) and low(4) are in
  `power_ethernet.my` (SHA-256 `8ebddfa3…b18463`, dated 24 November 2003 inside) of the
  archive that Netgear offers for the M4300:
  `downloads.netgear.com/docs/m4300/enu/230-11706-02/mib_files.zip` (SHA-256
  `7d7e6e8d…9eef72`, files of 23 July 2018, no firmware version given). An older copy, of
  22 June 2003 (`kcsinclair/mibs`, `Netgear-MIB`), ends at low(3), as RFC 3621 does.
  For the GSM7252PS and S3300 the codes are inferred: 4 for low does not fit the older
  list, and critical and high have the same codes in both. The S3300's web page has all
  four words, so 3 should be medium there. The GSM7252PS's has no medium, and the library
  refuses it.
- **Whether an SNMP change without an answer was made.** The library reads the port to see, and
  does not send the request again. If it cannot read it, the error says NOT KNOWN.

To settle, on a port with a device that may lose power, noting the firmware:

1. FASTPATH: save `poeInterfaceConfiguration.html` before and after each of the five
   settings is changed in a browser, with the request, and `show poe port configuration
   all` and a walk of `1.3.6.1.2.1.105.1.1.1.7` and of group 15 of the vendor subtree
   beside each.
2. GS728TPP: the PoE page, its request, and the same standard column, before and after
   the priority is set to each value; the unit of the limit, from its help page.
3. GS305EP: both PoE pages and each request.
4. For each change: whether the link of the device drops, and `get_poe` every second
   for half a minute.

## WEB-1 (2026-12-30): what the Plus switches' web pages rest on

"Ours" is a page that we saved from a real switch. ntgrrc and py-netgear-plus are
other projects; what we use of theirs is in `webui/testdata/http/`, and the rest
was only compared. "Reads them" says whether our parser gives the values that the
page shows. No answer to a write was ever saved, except where it says so.

| Model | Page | Used for | Rests on | Public pages: reads them? |
|---|---|---|---|---|
| GS305EP | `login.cgi` | login | ntgrrc, GS305EP | yes |
| | a redirect to `/login.cgi` | a session that ended | py-netgear-plus, GS308EP | yes; before, every call after it failed too, and a reboot was reported as done |
| | `getPoePortStatus.cgi`, `PoEPortConfig.cgi` | PoE, read and write | ntgrrc, GS305EP | yes, see POE-1 |
| | `dashboard.cgi` | ports | py-netgear-plus, GS308EP and GS308EPP | now; the page was invented and no real one could be read |
| | `portStatistics.cgi` | counters | the same | the same |
| | `vlan.cgi` | VLANs, PVIDs | py-netgear-plus, GS308EP | now; before, on three invented pages |
| | `8021qAdvanced.cgi`, `portPVID.cgi` | changing them | the requests that py-netgear-plus sends to all three models | no answer saved |
| | `device_reboot.cgi`, `logout.cgi` | reboot, logout | py-netgear-plus requests both of a GS308EP | no page saved |
| GS105PE | `status.cgi` | ports | ours, V1.6.0.4 | now; V1.6.0.17 has a column more, and every port was read as down and enabled |
| | `portStatistics.cgi`, `switch_info.cgi` | counters, address, name | ours, V1.6.0.4 | yes, V1.6.0.17 |
| | `portPVID.cgi`, `8021qCf.cgi`, `8021qMembe.cgi` | VLANs, read and write | ours, V1.6.0.4; the requests are what their forms have | yes, of a GS308E |
| | `login.cgi` | login | py-netgear-plus, V1.6.0.17 | yes |
| | `device_reboot.cgi` | reboot | not saved | a GS105Ev2's is known, only after a reboot |
| GS110EMX | all that are read | ports, counters, PVIDs, VLANs, address, name, login, a session that ended | ours | yes: ports, counters, address and login of V1.0.2.8 |
| | the address with DHCP on | address | assumed | none has it |

The GS308EP and GS308EPP are sisters of the GS305EP, and both other projects read
all three with the same code. That a GS305EP sends the same pages is still an
assumption for all but the login and PoE.

- **Not seen on any `dashboard.cgi`:** a disabled port, a forced speed, flow
  control turned on. A state that is not known is an error.
- **The GS105PE's `status.cgi` of V1.6.0.17:** py-netgear-plus saved it twice from one
  switch, whose `switch_info.cgi`, saved with it, says GS105PE and V1.6.0.17. A
  GS105Ev2 (V1.6.0.15) and a GS305E have the same columns. The heading "Port
  Description" tells the two forms apart, and a page with other columns is refused.
- **A disabled port on the GS105PE's `status.cgi`** was not seen either. Its status
  word is not known, so any is accepted if the setting is Disable and the linked speed
  "No Speed", as on the GS305EP.
- **Not known of the GS105PE:** what it sends when a session has ended, and which
  firmware first had the descriptions.
- **To settle on a GS305EP:** note the firmware, and save `dashboard.cgi`,
  `portStatistics.cgi` and `vlan.cgi`, with one port disabled, one forced to
  100M, and a VLAN with tagged and untagged ports. Then open one of them without
  logging in.
- **`vlan.cgi`:** captured only in the VLAN mode "advanced 802.1Q", without a voice
  VLAN. In another mode the library refuses to read or change VLANs. With a voice
  VLAN it reads them, and can set a PVID or delete a VLAN, but does not add or change
  one: that request also says which VLAN is the voice VLAN, and a wrong value could
  take it away.
- **What py-netgear-plus found out about the VLAN writes** (its code and comments;
  the switch is not named): a change that takes a port out of the VLAN of its PVID is
  dropped, and answered like any other; so is deleting a VLAN that does not exist; a
  PVID of a VLAN that the port is not in is answered with `@port@(vlan)` alone. The
  library refuses the first and the last before it sends anything, and also to delete
  the VLAN of a PVID, the voice VLAN and VLAN 1. After each change it compares every
  VLAN and PVID, the voice VLAN and its priority, and reports a side effect as an
  error.
- **The page must agree with itself:** as many VLANs as `vlanNum` says, and for each
  port the same VLANs in its own row as in those of the VLANs. It is an error
  otherwise.
- **A port whose PVID is a VLAN that it is not in** was never captured. NSDP can
  probably make one. The fake's page then marks no PVID for the port, which is an
  assumption. From such a page the library reads the VLANs, but not the PVIDs, and it
  changes nothing.
- **VLAN names:** whether the switch escapes `<` or `&` on the page is not known. If it
  does not, a name with one breaks the page, and the library could not delete that VLAN.
  So it sends only printable ASCII without `<`, `>`, `&`, quotes, backticks
  and spaces at the ends.
- **To settle the VLAN writes:** record what the browser sends and what the switch
  answers when a VLAN is added, changed, made the voice VLAN and deleted, when a port
  gets a PVID of a VLAN that it is in and of one that it is not in, and when a port is
  taken out of the VLAN of its PVID. Save `vlan.cgi` after each, once in each other
  VLAN mode, once with a VLAN named `a&b`, and once after NSDP gave a port a PVID of a
  VLAN that it is not in.

## WEB-2 (2026-12-30): a login to the S3300's web UI saves the configuration

Measured by the Python project (its commits 14b7de1 and 3a3803b, in
`docs/models/gsm7228ps.rst`) on an S3300-52X, 10.1.5.11, firmware 6.6.4.26, from
`show logging buffered` and `show startup-config` over telnet. This library has not
logged in to the web UI of a real S3300.

- **Seen:** four web logins, all only to read, and four saves, each in the same second:
  "UNITMGR[emWeb] ... Configuration propagation successful for config type 0". The time
  in the header of the saved configuration was that of the last web login.
- **Did not save:** four telnet logins, and a walk over SNMP.
- **So** even a read over the web UI makes every unsaved change permanent, whoever made
  it, and a restart no longer undoes it. `upload_certificate` always logs in there. All
  other operations use SNMP on this model unless the caller asks for the web UI.
- **Inferred:** a write over the web UI logs in before it makes the change, so that login
  saves what was there before, and the next one saves the change too. A client whose
  session has ended logs in again, which is one more save.
- **Not known:** whether Apply in the web UI saves, whether an SNMP write does, whether a
  failed login does, and what other models and firmware versions do.
- **In the code:** `LoginSavesConfig` in `webui.HTTPModelSpec`. `Switch.LoginWarning` has
  the text, which `gngsw` prints before the login.

**To find out for another model** with a command line, with `show` commands only:

1. Make sure that nothing unsaved is on the switch that must not be saved, since the web
   login may save it.
2. Over SSH or telnet note the end of `show logging buffered` and the time in the header
   of `show startup-config`. The rest of that output can hold secrets: do not keep it.
3. Log in to the web UI once, change nothing, and note the time.
4. Look at both again. A new "Configuration propagation successful" line or a new time
   means that the login saved. Log in over telnet as well, and look once more, to tell
   the two apart.

Whether other models have the same line and header is not known. The Plus switches and
the GS728TPP have no command line here, so this does not work for them.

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
- **Other models.** For the S3300 see [VLAN-3](#vlan-3-open-creating-and-deleting-vlans-on-the-s3300s-web-page).
  Both M4300s have such a page too, and the library refuses it there: it was never saved.
  It would take the HTML of the page while logged in, and from the M4300-16X two scripts.

## VLAN-2 (open): creating and deleting VLANs on the GS110EMX's web page

**Nothing here was sent to a real switch**, by this library or by Python (#42). The
root package refuses it; NSDP, the default, does the same job.

- **Known, from captures:** the page (`webui/testdata/http/gs110emx_cf8021q.html`), and
  the forms that it sends when its buttons are pressed in a browser with the scripts
  of 10.1.5.25, .26 and .27 (`gs110emx_vlan_submitted_forms.json`). The three switches
  serve the same scripts (`gs110emx_vlan_scripts.json`).
- **The danger:** the page also turns 802.1Q VLANs on and off, and warns that a change
  either way "will erase all current VLAN settings". Every form carries that setting.
  The writer sends it only as it is, and only if VLANs are on.
- **Assumed:** every reply to such a form. That a refusal is the page with a message in
  `errMsg` and that a form it cannot use gets an empty reply were measured on this
  model's other pages. Also assumed: that a new VLAN has no ports, that a VLAN which
  is a PVID cannot be deleted, how the page looks with VLANs off, and what is left
  after an erase.
- **Another program does much the same:** minkebox/minkenet, open source, sends the
  same fields for Add (`device/switch/netgear/gs110emx/write/vlan.js`, commit
  `12330d3`). For Delete it sends `selectedVLANs` without the `;` at the end that the
  page's own script puts there. Whether either was tried on a switch is not known.
- **To close it:** save the VLANs and PVIDs of a spare switch, create and delete a
  VLAN that nothing uses, compare everything over NSDP, and try the refusals. Python's
  `docs/superpowers/specs/2026-12-30-gs110emx-http-vlan-rows.md` has the steps, with
  the recovery. Then set `VlanRowsVerified` in `webui/endpoints.go`, in both libraries.

## VLAN-3 (open): creating and deleting VLANs on the S3300's web page

**Nothing here was sent to a real switch**, by this library or by Python. The root package
refuses it, before the login; SNMP, the default, and telnet do the same job.

- **Known, from captures** of the Python project (branch `s3300-http-vlan`, commit 0222c93,
  not in its main branch), all of 2026-12-30: the page of 10.1.5.11, firmware 6.6.4.26, with
  53 VLANs (`webui/testdata/http/gsm7228ps_vlan_configuration_live.html`), and the forms that
  it sends when its buttons are pressed in a browser with the switch's own scripts
  (`gsm7228ps_vlan_submitted_forms.json`).
- **Assumed about those forms:** nine more scripts and the frame around the page were never
  captured, and one script is the M4300-24X's. Stand-ins took their place. That the real
  ones change no field is assumed.
- **The danger:** the page's Reset Configuration erases every VLAN. The form that creates a
  VLAN carries it, as `v_1_1_1=Disable`; with the box ticked the browser sent `Enable`, and
  `v_6_1_5` in place of `v_6_1_4`. The writer always sends `Disable`, never `v_6_1_5`, and
  nothing at all, for a delete too, if the page shows anything but `Disable`.
- **Other than on the GSM7252PS:** a create also has `v_g_2_1_6=Disable` ("Make Static"), a
  delete the VLAN's number once more in `v_2_2_1` ("Last VLAN To Delete"), and neither has
  the settings for internal VLANs. For an empty name the page makes one up, `VLAN4007`; the
  writer refuses an empty name and says so.
- **By the page itself:** numbers 1 to 4093, and names of up to 32 letters, digits, dashes,
  spaces and underscores. VLAN 1 has the type Default and 4089 Auto-Video; the writer
  deletes only Static ones.
- **Assumed:** every reply; that a new VLAN is Static and has no ports; that an existing
  number and VLAN 1 are refused. Not known either: what becomes of the ports of a deleted
  VLAN, how long a write takes, and which VLAN goes if the table changes just before.
- **Saving:** the login before the write saves what was there before it, see
  [WEB-2](#web-2-2026-12-30-a-login-to-the-s3300s-web-ui-saves-the-configuration). So a
  restart brings back the VLANs from before the write only until somebody logs in again.
  Whether the write itself saves is not known.
- **What the writer sends** are the fields and values that the browser sent. Their order is
  another, and it leaves out what the browser sends twice. That the switch takes that is
  assumed too.
- **To close it.** If a write goes wrong, **the next web login makes the damage permanent**,
  whoever logs in, because it saves. So in this order:
  1. Get the yes of the owner of that very switch.
  2. Take a spare S3300, or a maintenance window with somebody on site and a serial console:
     the management address may be lost with the VLANs.
  3. Read the firmware over SNMP or telnet, not over the web UI. Is it 6.6.4.26?
  4. Stop everything else that logs in to the web UI: monitoring, `gngsw --backend http`,
     `gngsw record` and certificate renewals. Then look for unsaved changes. The owner
     decides whether they are saved or dropped, before the first web login, which would
     save them.
  5. Copy the running and the saved configuration off the switch. Both hold secrets, so keep
     them private. Note over SNMP the VLANs, their names and members, the PVIDs and the
     management VLAN. Over telnet note the end of `show logging buffered` and the time in
     the header of `show startup-config`, as in WEB-2.
  6. With another firmware, capture the page now and compare it with ours. That is a web
     login. If the page differs, stop.
  7. Use one small program and **one** `webui.Writer` session; the root package and `gngsw`
     refuse, so they cannot do this. The program logs in with a read and waits while you note
     the log and the time once more. Then it creates a VLAN that does not exist, gives it no
     ports, keeps the session open and waits. After an error, a timeout or a crash
     do not repeat it, make no other call with that writer, and do not log in again: a client
     that lost its session logs in by itself on the next call, and that saves. Go on with
     step 8.
  8. Before any other web login, look over telnet whether **the write itself saved**: a new
     "Configuration propagation successful" line in `show logging buffered` (other new lines
     do not count), or a new time in the header of
     `show startup-config`, since you noted them in step 7. This decides whether a
     restart can help in step 9. Then compare everything from step 5, the VLANs and the rest
     over SNMP and the running configuration with its copy.
  9. If anything but the new VLAN changed: no web login by anybody. If the write did not
     save, restart the switch, which interrupts all its traffic, and answer no if it asks
     whether to save. If it did save, a restart does not help, and what is left is to restore
     the copy, which nobody has tried.
  10. Only if nothing else changed, delete that VLAN in the same session, and do step 8 again.
      If the session is gone, or step 7 ended in an error, delete it over SNMP or telnet instead.
  11. At the end the saved configuration must not contain the test VLAN. If it does, save once
      more after the delete, with the owner's yes, and look again.

  Trying what the switch refuses is not needed: the library refuses those itself. Then set
  `VlanRowsVerified` in `webui/endpoints.go`, and the same in Python.

## PVID-1 (2026-12-30): setting a PVID on the web page of the managed models

Measured by the Python project (its #48, commit 917750d). This library sends the same
request, but has not sent it to a real switch.

- **The live run** was on a GSM7252PS (10.1.5.23, firmware 10.0.0.53). Port 1/0/45, without
  link, description or LAG, went from PVID 1 to 4001 and back, twice. Each request was
  answered after some 2 s, and one change took 9 to 12 s. The answer is the page again.
  `webui/testdata/http/gsm7252ps_pvid_apply_replies.json` has the requests and what the
  answers said. Only the Configured and the Current PVID of that port changed, both at
  once. SNMP showed no change to other PVIDs, VLANs, port state, descriptions and PoE.
- **A VLAN that the port is not in** is accepted there: VLAN 4001 had just been created
  without ports. That the port then still was not in it is inferred.
- **The pages and forms** of the GSM7252PS (10.1.5.22), S3300 (10.1.5.11, firmware 6.6.4.26) and
  M4300-24X (10.1.5.13, firmware 12.0.13.8) are captures. The forms were sent by a browser with
  the switches' own scripts (`fastpath_pvid_submitted_forms.json`). A few scripts were not
  captured; that they change no field is assumed.
- **Not known, GSM7252PS:** how it refuses; what it does with a port in a LAG, whose Current
  PVID was 0 in the capture. The library refuses such a port. Whether a login or APPLY saves
  the configuration.
- **Not known, S3300 and M4300-24X:** all answers, since nothing was ever sent to them. Above all:
  whether a port in access or trunk mode takes the change, as the command line drops it
  without a word; whether a new PVID changes the VLANs of the port; what becomes of a VLAN
  that the port is not in. The library refuses that VLAN, a port in a LAG, and without force
  one with tagged VLANs.
- **M4300-16X:** its page and scripts were never captured.
- **To close it,** on one S3300 and one M4300-24X, with the owner's yes: take a port without
  link that is in no LAG, in general mode and untagged in two VLANs. Note all PVIDs, VLANs and
  the port's mode over SNMP. Change the PVID to the other VLAN and back with one
  `webui.Writer`, since the root package refuses, and compare everything after each step. The
  login on the S3300 saves the configuration, so look for unsaved changes first. Then set
  `PvidRowsVerified` in `webui/endpoints.go`, in both libraries.

## PORT-1 (open): what each backend says about a port

"Set" is what is configured, "now" what the link does. Every backend has link and
speed. Every one but NSDP says whether a port is on. What a page does not say is null.

| Model and backend | Also read | Not there |
|---|---|---|
| GSM7252PS, S3300, M4300: command line | duplex now, set speed and duplex, set flow control | description, which takes one `show port description` per port, not captured; flow control now |
| GSM7252PS, S3300, M4300: SNMP | name, description, `ifOperStatus` | duplex (GSM7252PS, M4300) and flow control (GSM7252PS), as measured, and not tried on the others. The set speed and flow control are asked for in Netgear's port table, which nobody has seen, see [PORT-2](#port-2-open-setting-speed-duplex-and-flow-control); null if the switch does not have it |
| GS728TPP: SNMP | the same, duplex now, set flow control, flow control now | set speed |
| GS728TPP: web | name, description, duplex now, set speed and duplex, set flow control, flow control now | |
| M4300: web | name, set speed and duplex, set flow control, duplex now where the text names it ("10G Full", but "1000 Mbps") | description |
| S3300: web | the same, and the description | |
| GSM7252PS: web | name, set speed and duplex, duplex now as on the M4300 | description, flow control |
| GS110EMX: web | description, set speed and duplex, set flow control, duplex now | name |
| GS105PE: web | description (V1.6.0.17), set speed and duplex, set flow control | name, duplex now |
| GS305EP: web, from pages of a GS308EP | description, set speed and duplex, set flow control, duplex now | name |
| GS110EMX, GS105PE, GS305EP: NSDP | description, set flow control, duplex now for 10 and 100 Mbit/s | name, on or off, set speed |
| M7300, XS748T: SNMP, never tested | as the other SNMP models | not known |

- **On or off is unknown** (`AdminUnknown`) for a port whose value is missing or not
  known, with the switch's own word in `AdminText`. If no port has a known one, the read
  fails (package `internal/adminmode`). Measured are Enable and Disable, and
  `ifAdminStatus` 1 and 2. Assumed: 3, testing, is off (RFC 2863: it passes no packets).
- **`D-Disable` and `NA`:** the port pages of both M4300 have `D-Disable` in their list
  of values for Admin Mode, and that of the M4300-16X has `NA`
  (`m4300_ports.html`, `m4300_16x_portsConfiguration.html`). No captured port shows
  either. Assumed: `D-Disable` is a port that the switch shut by itself, so it is off,
  and the command line uses the same word. That is from the
  [LANCOM LCOS SX manual](https://www.lancom-systems.de/docs/LCOS-SX/CLI-Reference/5.30/EN/V5/6_1_14_show-port.html),
  whose `show port` has the same columns; a post in Netgear's forum shows it for an
  M4300, which was seen in a search result only. What `NA` means is not known.
- **Flow control on the M4300's port page** (column 1_2_20) offers `Disable`,
  `Symmetric` and `Asymmetric`. All ports show `Disable`.
- **A link of 2.5 or 5 Gbit/s over NSDP** has a speed code that is not known. It is
  reported as a link without a speed.
- **`FlowControl` is the setting** on every backend, and `FlowControlActive` what the
  link does. Off was measured on every managed model, the GS728TPP and the GS105PE, on
  only on the GS110EMX. The words and codes for on are assumed elsewhere, on the M4300
  from the list in its page: Disable, Symmetric and Asymmetric. Over NSDP it is the
  setting on the GS110EMX (30 ports of three, with and without a link); that the
  GS105PE and GS305EP mean the same is assumed.
- **A forced speed** was seen as "10G Full" only, on the managed models, and as 1000
  on the GS728TPP. The words for slower ones are in the lists of the Plus switches'
  pages. On the managed models they are assumed; a text that is not understood gives
  null. A disabled port of a Plus switch has no set speed, because Disable is one of
  the choices for it.
- **Turning on a port of a GS110EMX sets its speed to auto,** because the page has one
  setting for both. So nothing is sent for a port that is on already, and a fixed speed
  stays. For one that is off there is no other way.
- **PoE port 6 of the GSM7252PS** had the detection status 6, `otherFault`. Over SNMP
  it is now a fault, as on the web page and the command line.

**To record,** all of it by reading only:

1. GS305EP: `dashboard.cgi` and `portStatistics.cgi`, with the firmware.
2. SNMP walks of `1.3.6.1.2.1.10.7` (EtherLike) and `1.3.6.1.2.1.26` (MAU) on the
   S3300, both M4300 and the GS728TPP, and of `1.3.6.1.2.1.31.1.1.1` and
   `1.0.8802.1.1.2.1.4` (LLDP) on one of each.
3. Command line: `show port description <port>`, `show interface <port>` and
   `show lldp remote-device detail <port>`.
4. NSDP port status next to the web page on a GS105PE and a GS305EP, and on a GS110EMX
   with a 2.5 or 5 Gbit/s link.
5. Any page or walk with flow control on, half duplex, a forced speed, a disabled port
   or one that the switch shut. No capture of a managed model has flow control on.
   For a port that shows `D-Disable`, also its `ifAdminStatus`: 1 or 2?
6. GS728TPP: the LLDP page with a real neighbour.

## PORT-2 (open): setting speed, duplex and flow control

| Model and backend | Speed and duplex | Flow control |
|---|---|---|
| GSM7252PS: command line | `speed auto`, `speed 100 full-duplex`: run on a real one by the Python project (port 1/0/8, 2026-08-03) | `flowcontrol`, `no flowcontrol`: the same |
| M4300: command line | `speed 100 full-duplex` as in its manual, `speed auto` without the list that its manual shows; neither tried | `flowcontrol symmetric`, from the manual, not tried |
| S3300: command line | the same commands, not tried; no manual was found | `flowcontrol`, not tried |
| GS728TPP: web | from the page's own script, not tried by this library | refused |
| M4300-16X, M4300-24X: web | `portsConfiguration.html`: auto, 100 half and full, 10G full | on (`Symmetric`), off |
| S3300: web | the same, and 10 half and full | on (`Enable`), off |
| GSM7252PS: web | the same page: auto, 10G full | refused: the page has none |
| GS110EMX: web | `port_settings.html`: auto | on, off, if the port is set to auto or turned off |
| GS305EP: web | `port_status.cgi`: auto, 10 and 100 half and full | on, off |
| GS105PE: web | `status.cgi`: auto, 10 and 100 half and full | on, off |
| GSM7252PS, S3300: SNMP | Netgear's port table: auto, 10 and 100 half and full on a copper port | the same table: on, off |
| M4300: SNMP | the same without 10 | the same |
| other models: SNMP; NSDP, every model | refused | refused |

**None of the changes over the web or SNMP was tried on a real switch.** What each web one
rests on (for SNMP see below):

- **Managed switches:** the request that turns a port on or off, which the Python project
  ran on one of each (2026-07-30), with other values in the columns. On the M4300
  the columns are Autonegotiation `1_2_8`, Speed `1_2_14`, Duplex `1_2_15` and Flow
  Control `1_2_20`; on the S3300 `1_2_7`, `1_2_17`, `1_2_18` and `1_2_20`; on the
  GSM7252PS all is in Physical Mode `1_2_8`. The words for auto and 10G were captured on
  all of them (10G: `Disable`, `10G`, `Full`; on the GSM7252PS `10G Full `).
  The M4300's page has the lists for Autonegotiation, Duplex and Flow Control. `10` and
  `100` are from the manuals, and so is the S3300's `Enable` for flow control. The
  GSM7252PS's list was never seen, so its other speeds are refused.
- **GS110EMX:** the request that turns a port on or off, which was measured. The page
  shows a fixed speed as one code (`PHYSICAL_MODE`) and sends three others, which only
  `function.js` tells. So a fixed speed cannot be set, and flow control not on a port that
  has one. The port's description goes with it, as in that script (`sendPortStatusForm()`,
  quoted in the Python project's `endpoints.py`). `set_port_enabled` left it out until
  now. It was tried on a port without one, so whether the switch clears it is not known.
- **GS305EP:** the ntgrrc and py-netgear-plus projects both send this request, with these
  codes, and want the answer `SUCCESS`. The rate limits, the description and the setting
  that is not to change are sent back from the page, which is read as that of a GS308EP.
  **Both projects always send `priority=0`** and do not say of what. `dashboard.cgi` shows
  no priority. `PoEPortConfig.cgi` has one for each PoE port (`portPrio`; 0 is Low), and
  the request may set that. So the library reads that page first, refuses a port whose
  PoE priority is not low, and one that cannot be read, and reads it back afterwards. A
  port without PoE has none. If a tag of `dashboard.cgi` is named after a priority, the
  library refuses too.
- **GS105PE:** the codes are the places in the page's own lists (V1.6.0.4). The request
  with the port, speed, flow control and description is the one that py-netgear-plus
  sends to turn a port on or off. It knows two answers, `SUCCESS` and a page that says
  `Please wait...` and for how long. If that names no time, it waits
  4 s, and so does this library.
- **On the last three a port is off by its speed setting.** Setting a speed would turn it
  on, so that is refused.
- **After a change** the library reads the page again. The setting must be there, and all
  else that the page has of the port as before: on a managed switch every column of the
  row but Media Type, Physical Status and Link Status, on a GS305EP also both rate limits
  and the PoE priority.
- **Auto-negotiation has a column of its own** on the M4300 and S3300. In the captures it
  is Enable beside Auto and Auto, and Disable beside 10G and Full. Any other mix is read
  as not known: `100` beside Enable may be a list to negotiate from.
- **Members of a LAG** are refused without force. The managed web pages show them as
  `Trunk Member` in Port Type, `show port all` as `PC Mbr` in Type (captured: ports 21 to
  24 of the M4300-24X, 50 and 51 of the GSM7252PS). The M4300-16X and S3300 had none when
  they were captured, so there the words are assumed. The page of the GS728TPP and those
  of the smaller models show nothing of the kind to this library.

- **`flowcontrol symmetric`:** the manual of the M4300 (202-11997-09) has
  `flowcontrol {symmetric | asymmetric}`. On the command line this library sent the bare
  word, which may never have worked there. Neither form was recorded. The manual of an
  older line (M5300, version 10) demands the word too, and yet the GSM7252PS took the bare one, so
  that may have worked as well. If the switch refuses, the error has its words. On the
  GSM7252PS the help of `flowcontrol` offered no word at all, only the end of the line.
- **Symmetric** means that the port sends pause frames and obeys them. An asymmetric
  one only obeys them. The library reads both as on, and leaves an asymmetric port
  alone when asked to turn flow control on.
- **The speeds that can be forced depend on the port.** Recorded by the Python project:
  10, 100 and 10G on port 1/0/8 of the GSM7252PS, a gigabit copper port (2026-08-03);
  100 and 10G on port 1/0/15 of the M4300-24X, which is 10GBASE-T.
- **2500 Mbit/s** is `2.5G` in the manual of the M4300, not `2500`. That the M4300-16X
  takes it is assumed; the ports above do not offer it.
- **1000 Mbit/s** cannot be forced over the command line: a GSM7252PS refused it
  (2026-08-03). The manual of the M4300 lists it, but nobody has tried it there.
- **A limited list** (`speed auto 100`) cannot be set with this library. A port that has
  one shows only `Auto`: measured on the GSM7252PS (port 1/0/8, 2026-08-03) after
  `speed auto 1000`. So `auto` is always sent, even to a port that shows `Auto`, and
  the read-back does not prove that the list is gone. Only a forced speed that is there
  already is not sent again.
- **`speed auto` on an M4300:** its manual writes `auto {10G | 5G | 2.5G | 1000 | 100}`,
  so perhaps a speed has to follow there. The bare form was run on the GSM7252PS only.
- **Over the web** `auto` is always sent too. The manual of the M4300 says that its web
  page takes a list in Speed. Whether it then shows it is not known. Our request writes
  `Auto`.
- **GS728TPP:** its page has `adminAdvertisementList` and `operAdvertisementList`. The
  first is `10000000` on every port of the one capture. What the codes mean is not known,
  so the library does not read them, and always sends `auto` here too. The page's own
  request does not have them, so it may leave a list as it is.
- **After the change** the setting is read back, never sent again. If the link that
  drops is the one to the switch, that takes time. Over the command line the session
  stays open, and each read waits up to 20 s for an answer; there is no new login, and
  after that the error says to read the setting back. On the web pages, reads that
  get no connection are tried again, for up to about 50 s. How long a link really takes
  was not measured.

### Over SNMP

`agentPortConfigTable` is `.1.2.13` under the vendor root, in NETGEAR-SWITCHING-MIB (GSM7252PS,
M4300) and NETGEAR-SMART-SWITCHING-MIB (S3300), read in the copies that
[SNMP-1](#snmp-1-open-snmp-communities-and-snmpv3-users) names. **No recording of ours or of
the Python project has a row of it.** Column 2 is read-only, the others are read-write in both:

| Column | What the text says |
|---|---|
| 2 `agentPortIfIndex` | the interface that the row is for. The index of the table is `agentPortDot1dBasePort`, the bridge port |
| 11 `agentPortDefaultType` | the type of the port as a `dot3MauType`. While the port negotiates it is only kept, for when auto-negotiation is turned off; without auto-negotiation it takes effect |
| 13 `agentPortAutoNegAdminStatus` | 1 on, 2 off |
| 14 `agentPortDot3FlowControlMode` | GSM7252PS and M4300: 1 symmetric, 2 asymmetric, 3 off, since 2011 at least. S3300: 1 on, 2 off |

- **Two settings for one speed:** the library writes the type first, which changes nothing
  while the port negotiates, reads it back, and only then turns auto-negotiation off. Auto
  is the second alone, and leaves the last fixed type in column 11. If a step fails it stops,
  sends nothing again, and says what the port has. A lost answer is settled by reading. A
  change that does not show at once is looked for again for 5 s, unless the agent refused it;
  how long a switch takes is not known.
- **The index is the bridge port.** That it is the number of the interface too is assumed.
  Before a change the library reads column 2, and refuses if that is not the port,
  or missing. `get_ports` gives null for a port whose row says that it is another interface's.
- **What `get_ports` does with an odd value:** one that is not in the MIB's list gives null for
  that port. One of a wrong type, or a table that cannot be read, is an error. Turning a port
  on or off, its description and cycling its PoE do not read this table.
- **2.5G, 5G, 10G and more are refused.** The managed MIB does list types for 2.5G, 10G, 20G,
  25G, 40G and 100G, but not for copper ports, and no 5G. The S3300's names a `dot3MauType10GBaseSX`,
  which IANA does not have. 1000 is refused as on the command line, though the MIBs of the
  managed switches list it. 10 is refused on an M4300, which was seen to offer 100 and 10G.
- **Fibre ports** can only be set to auto. A speed is fixed only if column 11 has a copper
  type. If an M4300 shows its 10GBASE-T ports as 10GBASE-X, every fixed speed is refused there
  and only auto works. The same is so on an S3300 whose copper ports show no copper type: its
  MIB does not list 1000BASE-T. The first walk will tell.
- **Flow control on a GSM7252PS:** its command line offers only on and off, so its firmware may
  have the S3300's list. So 2 reads as null there, and turning it off sends 3, which such a
  firmware should refuse.
- **Flow control on an S3300:** its MIB has two values. If its firmware has the three of the
  managed switches all the same, turning it off sends 2, which is asymmetric there, and that
  reads back as off. Nothing would show it but the command line or the web page.
- **LAGs:** `agentLagSummaryConfigTable` (`.1.2.2.2`) has a row for each,
  `agentLagDetailedConfigTable` (`.1.2.2.3`) one for each member. If the switch shows no
  member of any LAG, it is not known whether the port is in one, and force is needed. That is
  so too on a switch whose LAGs have no members.
- **Assumed in the fake:** all of the above, that a copper port keeps 1000BASE-T, and that the
  agent refuses a type that the port does not have.
- **To find out** from the walks: does the firmware have the table; is column 2 the same as the
  index, and what is it for the ports of a second unit; which type has a copper, an
  SFP and a 10GBASE-T port, with and without auto-negotiation; which flow control value has a
  port that the command line shows as off; do the LAG tables show LAGs without members,
  and the members of one that has some. Then,
  with the owner's yes and on a port without a link, one change to 100 and back to auto, and
  flow control on and off, each compared with `show port`.
- **SNMP has to be named** for a change (`--backend snmp`), because it is the default backend
  of these models and nobody has tried it. After a trial on a model, take that model out of
  `portSettingsByName` in `snmp/port_settings.go`, one line; the refusal and the support tables
  follow. Then correct the texts too: the help of `gngsw speed` and `flow-control`,
  `portChangeNote` in `cmd/gngsw-mcp/write.go`, and the docs of `SetPortSpeed`.

**To record,** all of it by reading only:

1. Command line of an M4300 and an S3300, with `show` commands only: `show port all`, and
   `show running-config interface <port>` for a port with flow control on and for one
   with a fixed speed or a limited list, if there is one. **Never `speed ?` or
   `flowcontrol ?`:** on the GSM7252PS `flowcontrol ?` ran the command and changed the
   configuration (2026-08-03), and so may any command with a question mark.
2. GS110EMX: `/function.js`, the function `sendPortStatusForm()`. It turns the choices
   of the port page into the request. The codes for Auto and Disable were taken from it
   on 2026-07-31, but not those for the fixed speeds, and the file was not kept; of a
   later fetch there is only the checksum. Also the port page with a description that has
   `&` or `%`, to see how it is written there; for a space see PORT-3.
3. SNMP walks for the set speed and flow control: `1.3.6.1.4.1.4526.10.1.2.13` on the
   GSM7252PS and an M4300, `1.3.6.1.4.1.4526.11.1.2.13` on the S3300, the LAGs in
   `.1.2.2.2` and `.1.2.2.3` under the same roots, and `1.3.6.1.2.1.26` (MAU) on every
   model. `gngsw record` walks them all. What they have to answer is under "Over SNMP".
4. The port page of each switch in this table with one port set to a fixed speed and one
   with flow control turned on, and of the GSM7252PS the list in the head of Physical Mode
   (`/scripts/_xe_portsConfiguration.js`).
5. GS305EP: `dashboard.cgi`, and the script with `submitPortEdit()`, which says where the
   priority comes from. Then, on a port whose PoE priority is high, whether the request
   changes it.

## PORT-3 (open): setting a port's description over the web

| Model | Web page | Longest | |
|---|---|---|---|
| S3300 | `portsConfiguration.html`, column Description `1_2_2` | 64, from the manual | set, clear |
| GS110EMX | `port_settings.html`, `PORT_DESCRIPTION` | 20, `maxlength` of the page's field | set, clear, if the port is set to auto or turned off |
| GS305EP | `port_status.cgi`, `DESCRIPTION` | 16, `maxlength` on the page of a GS308EP | set, clear, if the PoE priority is low |
| GS728TPP | its XML pages, `interfaceDescription` | not known | set, clear; the Python project ran it |
| GS105PE | `status.cgi` | 16 | refused: V1.6.0.4 has no description, and with V1.6.0.17 no request that changes one is known |
| GSM7252PS, M4300 | `portsConfiguration.html` | | refused: the captured pages have no such column |

**On the first three this was not tried on a real switch.** SNMP and NSDP, the defaults, do
the same with a request that has nothing but the description.

- **The request carries the port's other settings on all three**, as the page has them. On
  the S3300 it is the row with the admin mode, speed, flow control and frame size, on the
  GS110EMX speed and flow control, on the GS305EP those and the rate limits and `priority=0`
  (see PORT-2). They are sent as they were read, and compared afterwards. Between
  the reading and the request, somebody else's change to the same port would be undone.
- **What was run,** by the Python project, to turn a port off and on: on an S3300 the same
  request (10.1.5.11 port 12, 2026-07-30), with an empty description in it, and on a
  GS110EMX one **without** `PORT_DESCRIPTION` (10.1.5.26 port 7, 2026-07-31). So on the
  GS110EMX the field itself is new. The page's form has it, Python's note on the page's script
  names it, and py-netgear-plus sends it. ntgrrc sends the GS305EP's request to give a port its name.
- **What that does not show:** both ports had no link and no description. So it says nothing
  of what the request does to a link, or whether a description is stored or kept.
- **Why it is not held back** all the same, as creating a VLAN on these pages is (VLAN-2,
  VLAN-3): the request names one port, the pages have nothing that erases more, and the web
  UI has to be named, since it is no model's default here.
- **Whether the link drops** for a moment, because the speed is in the request too, is not
  known. After the change, reads that get no connection are tried again for up to about 50 s.
- **S3300:** the login before the change saves what was there before it, see WEB-2.
  Whether the change itself is saved then is not known. The page's own script, which checks
  the text, was never captured. The description column has names with `.`, `-` and `?`.
- **A space on the GS110EMX:** two pages of a real one in py-netgear-plus
  (`pages/GS110EMX/0` and `1`) have descriptions with spaces, "Ceiling Projector" and
  "S. SHOP Uplink", with plain spaces in the HTML. A script turns them into `&nbsp;` in the
  browser only. So a read shows the space, and a `+` in one would be a `+`. What the page's script
  sends is noted in Python as URL-encoded, from which `%20` is inferred; the script was not
  kept. The library sends `%20`, and `%2B` for a plus, in every form for this model: also
  when it turns a described port on or off or changes its flow control, and for a space in
  the switch's name (`set_hostname`). It sent `+` for a space until now. Whether the switch
  takes that for a space is not known, nor was `%20` tried. py-netgear-plus gives its form
  to an HTTP library as plain fields, which normally makes a space a `+`. It sends a
  description only to keep the one that the port has.
- **Characters:** printable ASCII without `& < > " ' \` and `%`. How the pages show those
  was never captured, and a page that writes them plainly would break. Spaces at an end, or two
  together, are refused too. The library refuses all this, and a longer text, before the login.
- **To close it,** on a port that nothing uses: note all its settings over SNMP or NSDP, set
  `a b` over the web, compare all of them and those of the other ports, watch whether the
  link drops, and clear it. On the S3300 first do steps 1 to 5 of VLAN-3, since
  the login saves.

## PROMPT-1 (open): the prompt and the echo of a command

The library takes an answer only from the echo of its command to the switch's exact prompt.
Of real switches only one whole prompt was captured, that of an S3300. The rest is assumed:
how a switch echoes a command, and that it does so at all, what it prints before the prompt
if there are unsaved changes, and where a log line lands.

**The width of the terminal.** The library announces 500 columns: over SSH always, and over
telnet if the switch asks with `DO NAWS`. Python asks for 80 over SSH. It is not known
whether a switch looks at the width, or what it does with a command that reaches the last
column: wrap it, or redraw the line.

**To record**, with every byte that comes, control characters too (the program `script`
keeps them). All of it is reading; do not type `?`, which some of our switches act on at
once.

1. The login, `enable`, `terminal length 0` and one short `show` command, over SSH and over
   telnet.
2. A `show` command longer than 80 characters, typed in a window of 80 columns and then in
   one of 500. Spaces between the words may make it long enough.
3. Whether the switch asks for the size of the window over telnet (IAC DO 31).

## CONSOLE-1 (open): the serial console
- **State:** `--backend console` works against the fake switches. No console of a real switch
  was ever recorded or used, by this library or the Python one.
- **From NETGEAR's M4300 command line manual** (202-11585): Ctrl-U deletes to the beginning
  of the line. `logout`, in the User and Privileged EXEC modes, "resets the current serial
  connection", and says to save before that. The help text shown with it is "Exit this
  session. Any unsaved changes are lost." `serial timeout` ends an idle session, after 5
  minutes by default. `serial baudrate` has 1200 to 115200, with 9600 as the default.
- **From NETGEAR's support page** (<https://kb.netgear.com/23561>): 115200 baud, 8N1, no flow
  control; some older switches have 9600. It is printed next to the port. The two sources
  differ about the default, so 115200 here is not certain.
- **From excerpts in a web search, not read in full:** 9600 for the GSM7252PS; 115200 for the
  S3300, whose port is for NETGEAR's support and needs a special adapter.
- **ASSUMED:** that the console asks `User:` and `Password:` and has the prompts of telnet;
  that the login works as there on the GSM7252PS and S3300, and Ctrl-U and `logout` too; that lines end with
  CR alone; that log messages can come in between; what `logout` asks, if anything, about
  unsaved changes; and that after it the console asks `User:` again.
- **MEASURED of ser2net 4.6.4** (Debian, 2026-12-31), with a simulated switch: reads and a change
  work through it, and a second client gets "Port already in use" and CR LF.
- **NOT KNOWN:** whether "Any unsaved changes are lost" means what is running, or only what a
  restart loses anyway. The library's `logout` comes after every use, so a change that is not
  saved may depend on it. `gngsw` and the MCP server warn of it after each change. They do not log
  in again to look: that would type into a shared console a second time, for some seconds, and
  end with another logout.
- **To record,** with `gngsw --backend console --console DEVICE record DIR`: the login and the logout. By
  hand, on a spare switch: what `logout` prints after an unsaved change, and whether the
  change is still running afterwards; a wrong password; Ctrl-U in half a line; Enter at
  `Password:`; the console during a restart; and what it shows when the idle time is over.

## STATS-1 (open): what each backend counts on a port

What a backend does not show is null, never 0. "Captured" means that the text or column
is in a capture; the numbers of discards, collisions and transmit errors are 0 in all of
them.

| Model and backend | Bytes | Packets | Errors | Others |
|---|---|---|---|---|
| GSM7252PS, M4300: command line, captured | both ways | all, unicast, multicast, broadcast, both ways | received and sent; FCS, alignment, too short, fragments, jabbers | discards both ways, collisions |
| S3300: command line, assumed the same | | | | |
| GSM7252PS: web, captured | none | all, both ways; broadcast received | received and sent | collisions |
| S3300, M4300: web, captured on the S3300 and the M4300-24X | none | the same | the same | collisions, link down events |
| SNMP, all models | both ways | unicast; multicast and broadcast are assumed, and so the sum | received and sent; FCS and alignment if the switch has `dot3StatsTable` | discards both ways, assumed; collisions as FCS |
| GS728TPP: web | refused: no page is known | | | |
| GS110EMX, GS105PE: web and NSDP, captured | both ways | none | FCS only | none |
| GS305EP: web, from pages of a GS308EP, and NSDP | both ways | none | FCS only | none |

- **All packets are the unicast, multicast and broadcast ones.** That holds in both
  directions on all three captured ports that show the four numbers
  (`*_show_interface_ethernet_1_0_1.txt`; all are 0 on the one of the M4300-16X). No other
  capture has them side by side. `TestCapturedCountersAddUp` checks every such capture.
- **Over SNMP the standard counts otherwise.** By RFC 2863 `ifHCOutUcastPkts` and the two
  like it also have the packets that were discarded or not sent, and `ifHCInUcastPkts` and
  the like only those passed on, without the dropped ones. That these switches count the
  packets that were sent and received, as on the command line, is assumed. Nothing is
  subtracted.
- **FCS errors** are packets with a wrong checksum and a normal length. The command line
  counts fragments, jabbers and alignment errors apart from them. Whether the "CRC Error
  Packets" of the Plus switches include those is not known.
- **`dot3StatsTable` over SNMP** (EtherLike-MIB, `1.3.6.1.2.1.10.7.2`) has FCS and
  alignment errors and collisions in columns 2 to 5. Measured by the Python project: the
  GSM7252PS (10.1.5.22) has the table up to column 16, the M4300 has error counters in it,
  the GS728TPP (10.2.5.10) has it with column 19, and the S3300 has 1416 values under
  `1.3.6.1.2.1.10.7`. No values were saved, nor a list of the columns, so that 2 to 5 are
  there is assumed, and which rows. Nothing is known of the M7300 and XS748T. A column or row
  that is missing gives null.
  - By RFC 3635 `dot3StatsFCSErrors` leaves out frames that are too long or too short, and
    those with a broken last byte are in `dot3StatsAlignmentErrors` alone. That is what the
    command line's "FCS Errors" and "Alignment Errors" mean, so both go into the same
    fields. That the numbers are the same is assumed.
  - Collisions are `dot3StatsSingleCollisionFrames` and `dot3StatsMultipleCollisionFrames`,
    which leave each other out and count only frames that were sent in the end. Late (column
    8) and excessive collisions (column 9) are not read: a late one is counted as a collision
    too, and a frame with excessive ones was not sent.
  - **A 0 may mean "not counted".** By the RFC alignment errors do not count above 100
    Mbit/s, nor collisions at full duplex. It does not say what a switch answers for a
    counter that it does not support, and some may say 0.
  - All are 32 bits wide. The 64-bit ones (`dot3HCStatsTable`) are not read.
  - Too short, fragments and jabbers are not in this table but in RMON (`etherStatsTable`),
    and are not read over SNMP.
- **Receive errors** are the same number over SNMP and on the web page: 188 and 98 on
  ports 9 and 12 of the GSM7252PS, 5 on port 1 of the M4300-24X. On the command line the
  one port with errors had 6, all of them FCS errors.
- **Not of one moment.** Each counter is read by itself, so while traffic flows a sum is
  off by the packets that came in between.
- **Width.** Over SNMP bytes and packets have 64 bits, errors and discards 32, by the
  standard. The Plus switches send 64 bits. The command line and the web page of the
  M4300-24X show packet numbers above 32 bits; for the GSM7252PS and the S3300 no capture
  tells. A counter that is full starts again at 0, which looks like one that somebody
  cleared.
- **Discards** are "Receive Packets Discarded" and "Transmit Packets Discarded" on the
  command line. That `ifInDiscards` and `ifOutDiscards` count the same is assumed. The
  M4300-24X also had 120944 "Total Received Packets Not Forwarded" beside 0 discarded
  ones, which might be what SNMP counts. They are exactly its 12782 pause frames and
  108162 of "Unacceptable Frame Type".
- **Collisions** are the single and multiple collision frames of the command line. That
  the web pages' "Collision Frames" are their sum is assumed. Frames given up after too
  many collisions are left out.
- **Left out:** packets by size, rates, link flaps, pause frames, "Not Forwarded",
  "Total Transmit Packets Discarded", overruns, the counters of protocols such as
  spanning tree, and the time since the counters were cleared. NSDP has 24 more bytes
  for each port whose meaning is not known.

**To record,** all of it by reading only:

1. SNMP walks of `1.3.6.1.2.1.2.2.1` and `1.3.6.1.2.1.31.1.1.1` together with `show
   interface ethernet` and the web page, for the same port at the same time. Best is a
   port with discards, broadcast traffic or a half-duplex link. A port with
   `ifOutDiscards` above 0, read over SNMP and the command line at the same time, shows
   whether the packets sent include the discarded ones.
2. SNMP walks of `1.3.6.1.2.1.10.7` (EtherLike: FCS errors and collisions) and
   `1.3.6.1.2.1.16.1` (RMON: too short, fragments, jabbers) on one of each model, together
   with `show interface ethernet` for the same ports. `gngsw record DIR` reads both tables.
   Best is a port with FCS errors: the command line of the M4300-24X showed 6 on one.
3. `show interface ethernet <port>` on the S3300.
4. NSDP port statistics together with the web page on a Plus switch with traffic.

## LLDP-1 (open): what each backend says about a neighbour

| Backend | Kinds of the IDs | Description, capabilities | Management addresses | Names |
|---|---|---|---|---|
| SNMP, all managed models | both | yes | all | whole |
| Web: GSM7252PS, S3300, M4300, captured | chassis | no | one | whole |
| Web: GS728TPP, captured | both | yes | no | whole |
| Command line, captured (GSM7252PS, S3300, M4300) | no | no | no | cut at 18 characters |

The Plus switches have no list of neighbours.

- **Measured:** all 52 neighbours on the captured web pages have a MAC address as chassis
  ID. The page of the GS728TPP has the numbers of both kinds with their names. Its
  capabilities are 16 digits, `0011100100000000` for a Raspberry Pi, which fits bridge,
  WLAN access point, router and station in the order of IEEE 802.1AB.
- **Assumed over SNMP,** by the standard: the kinds (columns 4 and 6), the description,
  the capabilities and the table of management addresses. No walk with them is in the
  repository. So a switch without the table of management addresses, or that refuses it,
  gives null for them, and an address whose index does not fit the standard gives null for
  that neighbour. Neither makes the whole read fail.
- **The command line cuts names,** as in `sw-netgear-gsm ...`. That it cuts IDs the same
  way is assumed. The flag follows the dots, not the length, so a name that itself ends in
  `...` is taken for a cut one.
- **Not told apart:** a neighbour with a line break in a text can add rows to the table of
  the command line, on any port. Whether a switch passes such texts on is not known. SNMP
  keeps each text apart.
- **A quote on the web page:** the page of the GSM7252PS does not write a slash as an
  entity, as the other models do, so a quote in a text could add cells or replace true
  ones. A cell is called `1.<row>.<rows>`, and all captured pages with such cells have
  every row and every cell exactly once (31, 2, 4 and 11 neighbours). Go refuses the page
  otherwise, also those of ports, VLANs, users and syslog. So such a neighbour can make the
  read over HTTP fail, or cut its own text short, but not change or invent another.
- **Left out:** the vendors' additions (OUI) that the M4300-16X lists, power over MDI, VLANs
  and the time to live.

**To record,** all of it by reading only:

1. SNMP walks of `1.0.8802.1.1.2.1.4` on one of each managed model.
2. `show lldp remote-device detail <port>` on one of each.
3. A neighbour whose chassis or port ID is not a MAC address, with its row over SNMP, on
   the web page and on the command line.

## SNMP-1 (open): SNMP communities and SNMPv3 users

- **State:** `GetSNMPAccess`, `AddSNMPCommunity`, `ChangeSNMPCommunity` and
  `RemoveSNMPCommunity` were written from NETGEAR's MIB, and for the command line from
  manuals. Nobody has read or changed the
  table on a switch either way, so the fake follows the same texts.
- **Measured:** an S3300 answers the standard tables of SNMPv3 users and groups, with
  one user. Its table of login accounts has the columns that the MIB gives. `show users`
  of a GSM7252PS and an M4300-24X has columns for SNMPv3 access, authentication and
  encryption.
- **From the MIB:** NETGEAR-SWITCHING-MIB (GSM7252PS, M4300) and
  NETGEAR-SMART-SWITCHING-MIB (S3300), read in the copies at
  <https://github.com/librenms/librenms/tree/master/mibs/netgear>. They are proprietary,
  so they are not copied here. The objects are below `agentSnmpConfigGroup`,
  `1.2.6` under the vendor root:

  | Object | What the text says |
  |---|---|
  | `agentSnmpCommunityCreate` | writing a name creates an entry: read-only, address and mask 0.0.0.0, status config |
  | `agentSnmpCommunityName` | 1 to 16 characters, upper and lower case differ, unique; a duplicate is ignored |
  | `agentSnmpCommunityIPAddress`, `agentSnmpCommunityIPMask` | a client may use it if its address, masked, is the address; 0.0.0.0 with 0.0.0.0 is everybody |
  | `agentSnmpCommunityAccessMode` | 1 read-only, 2 read-write |
  | `agentSnmpCommunityStatus` | 1 active, 2 not in service, 3 config, which it must have to be configured, 4 destroy |

- **From manuals:** the M4300 manual (202-11997-09,
  <https://www.downloads.netgear.com/files/GDC/M4300/M4300-M4300-96X_CLI_EN.pdf>) allows
  six communities and gives `show snmpcommunity` columns but no sample. It writes the
  commands as `snmp-server community ipaddr ADDRESS NAME` and so on, and
  <https://kb.netgear.com/21913/> has another form for the same models, with everything on
  one line. The GS728TPP manual has a web page, System > SNMP > SNMP V1/V2, with at most
  five entries
  (<https://www.downloads.netgear.com/files/GDC/GS728TP/GS752TP_GS728TP_GS728TPP_SWA_07Feb2013.pdf>).
  The web pages are not used until recorded.
- **The command line** (GSM7252PS and M4300s) is used as the manuals say, with every answer that is not
  known an error:
  - **From the manuals** of both (202-11054-02 page 684 to 692, 202-11997-09 page 129 to 140): the
    commands `[no] snmp-server community NAME`, `snmp-server community ipaddr ADDRESS NAME`,
    `ipmask MASK NAME`, `ro NAME`, `rw NAME` and `[no] ... mode NAME`; six communities; a name of up to 16
    characters, "alphanumeric"; the names of the five columns of `show snmpcommunity`; that
    "the first entry is kept" if a name is added twice; and that `logging cli-command`, which
    logs every command, is **on by default**, so the name of a community can get into
    the switch's log and to its syslog servers.
  - **From another maker's manual:** how the table looks, and the words `Read Only`, `Read/Write` and
    `Enable`. IBM's CN1610 has a related command line, and its manual, SC27-6292-00, page 75
    (<https://www.ibm.com/docs/en/nseries/com.ibm.nseries.hardware.doc/cmsi/sc27629200.pdf>),
    the same five column names and this sample:

    ```
    SNMP Community Name Client IP Address Client IP Mask    Access Mode Status
    ------------------- ----------------- ----------------- ----------- -------
    public              0.0.0.0           0.0.0.0           Read Only   Enable
    private             0.0.0.0           0.0.0.0           Read/Write Enable
    netapp              0.0.0.0           0.0.0.0           Read Only   Enable
    ```

  - **Contradiction:** the article 21913 writes `snmp-server community NAME rw ipaddress ADDRESS
    ipmask MASK`, also for the M4300 and M5300. The manuals' form is used. A switch that
    knows only the other one would refuse the first command of a change. Of an addition it
    would take the first, so that the community exists, perhaps for everybody, and the error says so.
  - **Assumed:** the word `Disable`; that a new community is read-only (the manuals give only its
    address and mask, and say of the switch's own six that all but public and private are off), so
    it may be usable by everybody between the first two commands, which go out one after the other; that an accepted command prints
    nothing; that `.`, `-` and `_` can be typed in a name. With another word than `Enable` or
    `Disable`, the state is "not known": a change stops there, with the community off, and
    the error has the commands to repair it by hand.
  - **Not known:** what a serial console does with a command that does not fit in 80 columns with the
    prompt. The longest here has 61 characters, so that is so on an M4300. The echo is found if
    the switch only breaks the line, which the tests do in six ways. If it draws part of
    the line again, the change stops and the list is read.
- **Assumed:**
  - that these firmwares have the table, and show it to every community;
  - that nobody can use a community in the status config, which the text says only of
    "not in service". Taking a community that is in use out of service was never seen;
  - that a restart undoes a change that was not saved. On the S3300 it does so only until
    the next login to the web UI, by anybody, which saves the configuration. Whether an
    SNMP write makes it save is not known;
  - that the names in the table are the real ones. If the connection's own community is
    not in the list, every change is refused and it is not known which one is in use;
  - what an address with the mask 0.0.0.0 means. By the MIB no client fits, but it is
    shown as it is, with a warning if it is read-write;
  - in the fake: `noAccess` for a SET with a read-only community, `inconsistentValue`
    for a cell of a community that is not in config and for a seventh one, the lowest free
    number for a new one.
- **Recordings needed.** All of them hold secrets: the names of communities are in
  them. Replace each one by a made-up name such as `test-ro` of the same length **before
  the recording is saved**, and never commit an original.
  1. On a spare switch only, and only with Tim's yes: what status config does to a
     community that is in use, and whether active brings it back. Use a second read-write
     community, and have the serial console at hand.
  2. On the same: adding a community over SNMP, with the table read after each step.
  3. Reading only, on each model: a walk of the table (columns 1 to 6), and of
     `usmUserTable` and `vacmSecurityToGroupTable`. Do the names show as they are, and
     does an entry have position 0?
  4. `show` commands only, on each model with a command line: `show snmpcommunity`,
     `show snmp-server`, `show snmptrap`, `show trapflags`, `show users`. For the first, also
     with a community that is off, one that is read-write, and one of 16 characters.
  5. On a spare GSM7252PS and M4300, with the serial console at hand, on the command line: what each
     of the commands above prints, `show snmpcommunity` after each, the answers to a name
     that is there already, to a seventh one and to a name that is not there, the lines of `show running-config`
     about SNMP, and what `show logging buffered` has of all this. On the serial console also the echo of a
     command that is longer than the line.
  6. The web pages below System > SNMP, opened but not submitted.

## MGMT-1 (open): the management address on the GS110EMX's web page

`set_mgmt_ip` over HTTP sends the form of `sysInfo.html`. NSDP, the default, does the same with a
request of its own; neither was ever tried on a real switch.

- **Known:** the page and its form (`webui/testdata/http/gs110emx_sysinfo.html`): the name, DHCP on (1) or off
  (2), address, netmask and gateway. The page's script `submitSwitchInfoForm()` sends the whole form with
  `ACTION=Apply` (read on 10.1.5.27, firmware 1.0.2.8, 2026-08-05).
- **Tried:** the same request, by the Python project on that switch, with a new name and the address as it was.
  The switch took it, and address, netmask and gateway stayed as they were.
- **Another program sends it too:** minkenet, with DHCP off as 2 and the three addresses
  (`device/switch/netgear/gs110emx/write/name+ip.js`, commit `12330d37`). It leaves out `refresh` and `errMsg`.
- **Not known:** what the switch answers when the address changes, and whether before or after it moves; whether it
  applies the change at once, and keeps it after a restart; what its error for a bad value looks like; whether the
  session goes on at the new address. The place of the session at the old one may stay taken
  until it runs out. Also not known: whether it takes the gateway 0.0.0.0, for none, which the library lets
  through; and whether it escapes a quote in the name, which is on the same page. The library refuses the change
  if it cannot tell where the name ends.
- **What the library does:** it sends the request once, and reads the page at the old address. If nothing answers there,
  or another switch does, the error says that the outcome is not known and where to look. It does not log in at
  the new address. An address, netmask or gateway that can never be one is refused before the login, as on every
  backend (`internal/mgmtip`); that the gateway is in the same network is not checked. If the switch has these
  values already and no DHCP, nothing is sent.
- **The session token can reach another device.** It is in the address of the page that is read afterwards, without
  encryption. If the switch has moved and another device has its old address, that device gets the token,
  which may still be valid on the switch at the new one.
- **In the fake** the address changes only in the pages: it goes on answering where it was.
- **To settle,** on a spare switch, with a computer in both networks and its button for a factory reset in reach: note
  `gngsw ip` over NSDP and HTTP; `gngsw --backend http ip set` with another address of the same network, and
  record what comes back; look for the switch over NSDP; set the old address again; restart it and read again.

## IPV6-1 (open): the IPv6 management address

`get_ipv6_config` reads it. `set_ipv6_enabled`, `set_ipv6_address`, `delete_ipv6_address`,
`set_ipv6_gateway` and `delete_ipv6_gateway` change it on the GSM7252PS (command line), and all
but the first on the GS728TPP (web UI). This library never made such a change on a real switch.

**What a switch showed:**

- **GSM7252PS and S3300**, `show network`: IPv6 on, a line `IPv6 Prefix is` for each address, one
  `IPv6 Default Router` for each router (two on both), `Configured IPv6 Protocol` DHCP and
  `IPv6 AutoConfig Mode`. The addresses do not say where they come from.
- **M4300-16X**, `show ip management`: the interface (vlan 5), one label for both addresses with
  `[DHCP]` behind the second, an empty gateway, `IPv6 Enable Mode` and `Address DHCP Mode`. It
  says nothing about autoconfiguration.
- **M4300-24X**, the same command: only `IPv6 Management Interface is not Configured.` The library
  calls this off. INFERRED: the manual says that a switch has no such interface by default.
- **GS728TPP**, its web page `IPConf_master.xml` (firmware 6.0.1.30, Python's issue #28): state,
  autoconfiguration, addresses with an `origin`, and an empty list of gateways. Only the link-local
  address was there, with origin 5. The library calls 5 "autoconfigured", as that issue does. In the
  standard IP-MIB 5 is `linklayer`, "an address created by IPv6 stateless auto-configuration" (RFC
  4293). INFERRED: that the switch uses these numbers. That project
  later set a gateway, which read back with `type` 1, though it had been sent as `addrType` 2.
- **GSM7252PS**, the web: `sysInfo.html` has the addresses, with a link to `/ipv6Configuration.html`.

**Read, but never seen:** the word for off (`Disabled`, `None`, and 2 on the GS728TPP), other words in
brackets than `DHCP`, and several gateways on an M4300. An unknown state is an error that quotes it,
and so are an unknown label with IPv6 in it and an address without a label that is known;
an unknown word in brackets or an unknown origin is shown as it is, since the address is right all the same.

**Not read, and why:**

- **SNMP:** the MIB for the M4300 (230-11706-02, see POE-2) has the objects of `network ipv6`, below
  `agentNetworkConfigGroup` (`<vendor base>.1.2.3`, 12 to 17), and the standard ipAddressTable
  (`1.3.6.1.2.1.4.34.1`) has a prefix and an origin for each address. No walk of either was
  kept. An M4300 rejects the other `network` commands, so the first may be empty there.
- **The web pages of the GSM7252PS, S3300 and M4300s:** not recorded.
- **GS110EMX, GS305EP, GS105PE:** no page and no NSDP tag for IPv6 is known.
- **The service port** (`show serviceport`) and routing interfaces: not the management interface.

**What the changes rest on.** Nobody has recorded any of these commands. The library sends those of
the GSM7252PS, but for `eui64`, `autoconfig` and `dhcp`, and the requests of the GS728TPP. It
refuses the M4300s, where a guess could delete the interface that somebody uses, and the S3300:

| Model | Source | Commands |
|---|---|---|
| GSM7252PS | FROM THE MANUAL, 202-11054-02, page 717 and 718 | privileged mode: `[no] network ipv6 enable`, `[no] network ipv6 address {ADDRESS/LENGTH [eui64] \| autoconfig \| dhcp}`, `network ipv6 gateway ADDRESS`, `no network ipv6 gateway`. Several addresses can be configured |
| M4300 | FROM THE MANUAL, 202-11997-09, page 65 and 828 to 830 | global configuration: `ipv6 management {vlan N \| port U/S/P} {autoconfig \| dhcp \| PREFIX LENGTH}`, `no ipv6 management`. It **deletes the interface that was there**. More addresses: `[no] ipv6 address ADDRESS/LENGTH [eui64]`, `[no] ipv6 address autoconfig` and `dhcp` in the configuration of an interface (page 828 to 830). A gateway: `ipv6 route ::/0 ...` (page 830), with the interface if it is link-local. INFERRED: that these two work for the management interface |
| S3300 | none | no manual describes its command line |
| GS728TPP | the page's own script, and one change by the Python project | `IPv6AddressList` and `IPv6GatewayList`, with set and delete. It is saved at once, as far as the downloaded configuration shows |

ASSUMED for the GSM7252PS: that it answers these commands with nothing, as other settings, that
it shows a new address or gateway within some seconds, and that `network ipv6 gateway` replaces the one
that was set, though the manual speaks of "gateways"; a warning names what it lists beside the new one. The manual asks for a global address, so the library
refuses to add or remove a link-local one. ASSUMED for the GS728TPP: that `type` 1 and `addrType` 3
are link-local, as in its script, and that a gateway can be removed alone, by the first half of
the request that replaces one. Whether it saves was seen once, in the startup configuration; nobody
has restarted it afterwards. How it turns IPv6 on or off is not known. Both show no difference
between an address that was configured and most that were learnt, so "it is there already" does
not mean that it stays, and the library cannot make a learnt one permanent, not with `force` either.

INFERRED: that the `status` of an address on the GS728TPP is that of RFC 4293, as its `origin` is: 1 was
seen, 6 is tentative and 7 a duplicate. A new address with another status than 1, or with an unknown word in
brackets on the command line, gives a warning. Turning IPv6 on is for the GS728TPP's own web UI.

**Recordings needed,** by reading only. `gngsw record` makes the first three now:

1. Over SNMP, all models: the two tables above.
2. With `--backend http`: `/ipv6Configuration.html` of the GSM7252PS and S3300 (guessed there).
   Nothing captured names such a page of the M4300s.
3. With `--backend http`, the GS728TPP: the page now that it has a static address and a gateway,
   for their `origin` and `type`.
4. By hand, an M4300 with an address of its own and one from autoconfiguration: `show ip management`.
5. By hand, a switch with IPv6 or DHCPv6 off: `show network` or `show ip management`.

And by changes, each on a switch that can also be reached another way, over IPv4 or the console:

1. The GSM7252PS: each command of the table with its answer, `show network` before and after, a
   second time with an address that is there already, and `show running-config`.
2. The GS728TPP: the answer to removing an address and a gateway, the page afterwards, the
   request that turns IPv6 off and on, and a restart after a change.
3. An M4300: `show ip management` and `show running-config` before and after `ipv6 management ...`,
   `ipv6 address ...` and `ipv6 route ::/0 ...`.
4. The S3300, over telnet: the help for `network ipv6 ?`, then as for the GSM7252PS.

## NSDP-1 (open): whether NSDP is on, and turning it on and off

`set_service` with `nsdp` is refused on every model, and `get_services` does not show NSDP. The Plus switches
have a setting for it in the web UI, but no page with it was ever captured. The refusal says where the setting
is, and so does the error when a switch does not answer over NSDP at all. Everything here was read on
2027-01-01; nothing of it was tried on a switch.

| Model | The setting | From | Its page |
|---|---|---|---|
| GS110EMX | System > Management > Discovery and Management, NSDP: Disable or Enable, on by default | manuals 202-11810-01 (2017) and -05 (2021) | address and form not known |
| the same, from firmware 1.0.1.4 | NSDP Discovery, on by default, and NSDP Management, off by default | [release note](https://kb.netgear.com/000061329/GS110EMX-Firmware-Version-1-0-1-4) | the same |
| GS105PE | System > Management > Switch Management Mode: "Web browser only" or "Web browser and Plus Utility". The first is the default from 1.6.0.6 on | [release note](https://kb.netgear.com/000061257/GS105PE-Firmware-Version-1-6-0-6) | known from two sisters, below |
| GS305EP | SETTINGS > SWITCH DISCOVERY, a button for NSDP, on by default | manual 202-12193-02 (January 2021) | address and form not known |
| M4300-24X, M4300-16X | the manual of the command line does not mention NSDP | 202-11997-09 | none known |
| GSM7252PS | the same | 202-11054-02 | none known |
| S3300, GS728TPP | the manuals only list "Smart Control Center: Enabled" as a default, and no setting | 202-11377-01, 202-11137-01 | none known |
| the models from data sheets | not looked up | | |

This library speaks NSDP only with the first three models, and has no captures of NSDP from the others.

- **The GS105PE's page, third-party:** the firmware of its sister GS305E has a page `plus_utility.cgi`, "Switch
  Management Mode", with a form that sends `plusUtility`, `1` for "Web browser only" and `0` for "Web browser and
  Plus Utility", and `hash` (dump in [olerem/bootrom-collection](https://github.com/olerem/bootrom-collection),
  commit `87567814`, `realtek_rtl8367n/netger_gs305e/flash_rom.txt`). The project
  [b1tninja/gs105ev2](https://github.com/b1tninja/gs105ev2) (commit `d034bee7`) read the same in the firmware
  of a GS105Ev2, and has a program that sends it, but reports no run of it. That a GS105PE has the page at
  this address is ASSUMED, and what it answers to the form is not known.
- **What the setting does to NSDP is not known.** The help text in the GS305E's firmware says of "Web browser only"
  that the switch can no longer be managed with the Plus Utility, but that this program still finds it. That
  this means NSDP is our reading: the text does not name it. The GS105Ev2 project got no answer at
  all from a switch with firmware 1.6.0.6, and supposes that this setting is why; it did not read the setting.
  So "off" may mean that only writes fail, or that nothing answers.
- **Newer firmware may have no NSDP.** A GS105Ev2 has none from 1.6.0.15 on
  ([release note](https://kb.netgear.com/000070626/GS105Ev2-Firmware-Version-1-6-0-24)). According to the
  GS105Ev2 project its page is then `switch_discovery.cgi`, for UPnP; NETGEAR does not say that. A GS105PE seems
  to keep NSDP: its firmware 1.6.0.17 still answered in a simulator, as the Python project found, and NETGEAR's notes
  for it say nothing of an end. For the GS305EP they say that
  the old Switch Discovery Tool, which used NSDP, no longer works from 1.0.1.4 on, and that UPnP is new
  ([release note](https://kb.netgear.com/000066309/GS305EP-Firmware-Version-1-0-1-4)).
- **Two GS110EMX did not answer** over NSDP on 2026-10-14, beside one that did with the same firmware
  ([issue #21](https://github.com/mithro/python-netgear-switch-library/issues/21) of the Python library). On 2026-12-30 all
  three answered reads (`nsdp/testdata/gs110emx_reply_headers.json`). Why they did not before, and whether this setting had
  to do with it, is not known.
- **To record,** reading only: on a GS105PE `gngsw --backend http record DIR`. On a GS110EMX and a GS305EP, log
  in with a browser, open the page and save its source and address; on a GS110EMX note
  also whether it answers over NSDP at that time.
- **To settle,** on a spare switch, with the web UI open: turn the setting off by hand, save the source of the page
  again and what the browser sent, and see what NSDP then does: `gngsw --backend nsdp ports`, and `gngsw --backend nsdp
  hostname set` with the name that it has. Then turn it on again.
- **When this is built,** turning NSDP off has to be refused without force over NSDP itself, and the web UI is the
  only way to turn it on again.
