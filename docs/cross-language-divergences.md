# Cross-Language Divergence Baseline (Go vs Python)

Accumulating record of ADJUDICATED, deliberate behavioural deltas between this
library and the pinned Python reference. The slice-10 cross-language
conformance suite treats everything NOT listed here as a parity bug. Each
entry: where, what differs, why accepted, and what the cross-tests must (not)
compare.

## Writes, MCP servers and CLIs

`test/crosslang/known.go` has every difference that the write, MCP and CLI tests
find, case by case: what each side does, and why. A test fails when one of them
goes away or becomes another. Those that no other section describes:

1. **Telnet becomes SSH** (`_dispatch.py:265` `build_sync_cli_client`): asked
   for telnet, Python's CLI and MCP server use SSH on every model that has it. They cannot be
   compared with Go's over telnet there, so the tests compare Go over telnet with
   Go over SSH, and `TestPythonTakesTelnetForSSH` fails once Python is fixed.
2. **Text that is not ASCII**, on a command line: Python sends Latin-1 and Go
   refuses it, see "Command-line backend and gngsw". No capture shows what a
   switch does with it. Both read each byte that a switch sends as one Latin-1
   character. A name that was stored as UTF-8, over SNMP for instance, therefore
   reads "BÃ¼ro" over the command line in both. A user name or password that is
   not ASCII goes out over telnet and a console as UTF-8 from Go, and as Latin-1
   from Python.
3. **Quotes and newlines in SNMP text**: Python reads `snmpwalk`'s output, takes
   only the first line of a value and keeps the backslash before a quote. So it
   reports a port description with either as failed, though it was written.
4. **Arguments**: Python's MCP server drops an argument that a tool does not have
   and turns `"2"` into 2; Go's refuses both. Go's CLI takes `--backend` in any
   case but no shortened option names, and no spaces around a port number.
5. **MCP text blocks**: the Python SDK sends a list as one text block for each
   item (a PVID as two, the port and the VLAN) and a string as it is. Go sends
   every result as one block of JSON. `TestMCPTextBlocks` pins it.
6. **`show users`, `show ip http`, `show telnetcon` and `show ip ssh`** are
   missing in Python's fake, so Go's `get_users` (the first) and `get_services`
   (the other three) fail there over SSH and telnet (`notInPythonFake` in
   `test/crosslang/pending.go`). Go's fake is right: a GSM7252PS and an
   M4300-24X answered all four. That the other models have them is assumed.
7. **What the fakes start with**: Go's has users and services on the M4300-16X
   and S3300, the M4300-16X's address and the GS728TPP's counters over SNMP.
   Python's has none of them, so its web pages of the M4300-16X's users and
   services fail. Go's GSM7252PS, S3300 and M4300-24X have their address from DHCP, as
   the recorded command lines show; Python's have it as static. Which values are measured is in the comments of
   `virtual/seed.go`; `virtual/answers.go` lists what is still empty.
8. **What the fakes refuse**: Go's hangs up on new clients once HTTP, SSH or telnet
   has been turned off, and answers nothing over SNMP as an M7300 or XS748T, which
   nobody has recorded. Python's goes on serving, and gives empty lists for those two.
   Python would need both, and a count of web requests without a login, with which
   Go's tests show that the client logs in first.

Not compared:

- the wording of help, usage and errors, and which stream a CLI writes them to
  beyond what stdout holds. Exit codes, stdout, whether stderr is empty and the
  kind of error are compared;
- Go's descriptions of single MCP arguments, which Python's server does not have,
  and the `structuredContent` that Python's SDK sends beside the text;
- Python's asynchronous API: the tests drive the synchronous one;
- `save_config`, `set_poe_config` and the writes of SNMP communities, until Python has
  them (its #35 has the first over SNMP only, not over the command line), `set_service`, which Python leaves out on purpose, and `generate_ssh_host_key`,
  `delete_ssh_host_key`, `upload_ssh_host_key_scp`, `generate_https_certificate` and `delete_https_certificate`, and the five changes of IPv6 (all in `pendingWrites`), and the serial console, see "Reboots
  and the serial console";
- `get_snmp_access` and `get_ipv6_config`, until Python has them, and `get_ssh_host_key_status` and
  `get_https_certificate_status`, which only Go has
  (`goOnlyReads`);
- `gngsw support` and the tool `get_support`, which show the capability table with its
  reasons and caveats. Only Go has them (`goOnlyReads`);
- the words of the reasons in the capability table. Python's send the user of a GS110EMX
  or GS105PE to HTTP for PoE, which neither has, and that of a GS305EP or GS105PE to
  HTTP for turning a port on or off, which neither library can do there. Go names
  another backend only where that one works (`TestReasonsPointToWhatWorks`);
- the warning that `gngsw` prints on standard error before it logs in to the web UI of an
  S3300, which saves the configuration (WEB-2 in `docs/hardware-findings.md`). Python has
  this in its documentation, and its CLI prints nothing;
- what a client does about lost packets, slow answers, cancelling and dropped
  connections, which each library's own tests cover;
- `cycle_poe` and `clear_poe_fault` through the CLIs and MCP servers on more than
  one model for each backend, or on a port that is not there, since they wait for
  seconds. The libraries themselves are compared in full.

Through the CLIs and MCP servers every case of a write runs on the first model
that has it over a backend, and the usual one on the others. `TestWrites` runs
them all on every model with the libraries.

## Reboots and the serial console (December 2026)

Go follows Python #18 and #38 here. `TestRebootsOverTheCommandLine` and
`TestRebootsOverTheWeb` compare what each library makes of a reboot, on every model
that has the backend. Neither facade, CLI nor MCP server can reboot a switch, so
they call the writers behind the facades. No reload dialogue and no reply to a web
reboot was ever captured: one question was reported by an M4300's user, and the
rest is assumed (`fastpath/reload.go`).

1. **A session that had already ended** is an error in Go's `Writer.Reboot`, which
   says that the switch was not rebooted. Python logs in again first
   (`cli_write.py` reboot): its transport can, while a Go `Session` is one login.
2. **A command that could not be written** is reported as not sent, and a
   cancelled reboot leaves the question without an answer. Python calls the first
   an unknown outcome and has no way to cancel.
3. **After a failed command on a serial console** Python's transport refuses to
   connect again while a question is open (`transport/cli/console.py`). In Go the
   session refuses further commands, and the next `NewSerialTransport` finds the
   question itself: it presses Enter, types nothing else and quotes it. Python does
   the same with a new transport.
4. **The console's line must be quiet for 0.3 s** before Go takes it for a prompt
   (`fastpath/serial.go` serialSettle), and before it types anything it listens for 1 s. Python waits the whole read timeout each
   time, because pyserial's read does.
5. **After the "y" to the reload question** Go never says that the switch did not
   reboot, whatever it prints: boot text can look like a prompt, as "(Unit 1 -
   Waiting to select management unit)>" does. Python takes a prompt or a further
   question for "did not reboot" (`transport/cli/session.py` run_reload), which is
   wrong if the switch is going down. `reboot_test.go` has both answers.
6. **Lines on a console end with CR**, in Python with CR LF
   (`transport/cli/console.py`, `session.py`). A console that takes the LF for a
   second Enter answers `Password:` with nothing and asks for the user again;
   Python may then type the password there, where it is shown. Later each command
   would get two prompts, and Python would take the second for the answer to the
   next one. Go also types nothing at "Enter new password:", which
   Python takes for the login's password prompt.

7. **Go only:** the console as a backend of the facade, `gngsw` and `gngsw-mcp`. Python has
   the transport alone (`ConsoleCliTransport`), which a program has to put together itself. Go also locks
   the port, refuses a console where somebody is logged in unless told otherwise, deletes a
   half typed line, logs out at the end, and reaches a raw TCP port.

The serial console is not compared, since the two would need a fake that serves
both on a pseudo-terminal. Each library tests its own login and reload there.

## Creating and deleting VLANs on the GSM7252PS's web page (December 2026)

Ported from Python #41 (`webui/fastpath_vlan.go`). The requests are the same. Go
differs in these.

1. **A number or name that the page does not take** (VLAN 4094, a name with other
   characters or over 32 long) is refused before anything is sent. Python reads the
   page first and lets a plain `ValueError` out.
2. **An error after the write** names only the VLANs and settings that are not as
   they should be, and says so if the requested VLAN is not among them; Python prints
   the whole table twice. If the page cannot be read
   back, Go returns the cause and says what is known of the write
   (`errUnverified`, `errSentUnverified`), where Python raises a
   WriteVerificationError.
3. **60 seconds** is the limit for a whole request to this page; in Python for each
   wait for data. On the GS110EMX, Go gives it to the write only.
4. **The reasons for refusing the other managed models** also name SNMP and the
   command line.
5. **The page read back must be complete**, with the fields and buttons that come
   after the table. Python checks that only before the write (`_vlan_page_without_reset`),
   so a page cut off in the last row can make an ignored delete look done.
6. **The form must be the page's own**: its address and `submit_target` are compared
   with the path that was read. Python posts to whatever address the form names.

## Creating and deleting VLANs on the GS110EMX's web page (December 2026)

Ported from Python #42 (`webui/gs110emx_vlan_rows.go`). The requests are the same,
and neither library's facade sends them: they were never tried on a real switch
(`VlanRowsVerified`, `vlan_rows_verified`). See VLAN-2 in `hardware-findings.md`.
The crosslang test therefore uses the writers. Points 2 and 3 above hold here too.

1. **VLAN 1 and numbers outside 1 to 4094** give an error wrapping `ErrHTTP`; Python
   raises a plain `ValueError`.
2. **The form must be the page's own**: its address is compared with the path that was
   read. Python posts to the path without looking at the form's address.
3. **The status of 802.1Q VLANs must be unmistakable** (`emxVlanStatus`): one
   `data-select-value` on the page in any spelling, no comment, and both buttons for
   it as captured. Python (`_EMX_VLAN_STATUS`, `parse.py:424`) counts only the exact
   text `<tr data-select-value="…">`. So a second status in another form, or a real one
   beside a commented one, goes unnoticed, and the form could then erase every VLAN.
4. **A refusal after which the change is there** says both.
5. **The refusal of the facade** names NSDP as the way to do it, and says that the
   page can erase every VLAN.

## Creating and deleting VLANs on the S3300's web page (December 2026)

Ported from Python's branch `s3300-http-vlan` (0222c93), which is not in its main branch. So
the pinned Python calls both unsupported where Go says that they were never tried
(`pendingVerdicts` in `capabilities/matrix_parity_test.go`), and has no page in its fake to
compare with. The requests are those of the branch, and neither library's facade sends them.
See VLAN-3 in `hardware-findings.md`. The points for the GSM7252PS above hold here too.

1. **"Disable" for the reset and for "Make Static" is written by Go itself**, after it has
   checked that the page shows it. Python sends back what the page shows, after the same check.
2. **An empty name** is refused before the page is read, with an error wrapping `ErrHTTP`;
   Python raises a plain `ValueError` afterwards.
3. **The refusal of the facade** names SNMP and the command line as the way to do it, and says
   that the page can erase every VLAN.

## Deleting a VLAN, every backend (December 2026)

1. **Force is also needed if a protected port has the VLAN as its PVID**, member or
   not (`guardVLANDeleteMembers` in `switch_write.go`). Python looks at the members
   only (`_guard_vlan_delete_members`). What a switch does with such a port is not
   known.
2. **Only the one VLAN is read** for the check, and only if there are protected
   ports. Python reads every VLAN each time, which over the web and the command line
   takes a request for each. Go's command-line writer also reads just the one before
   and after creating or deleting a VLAN and after changing its members. It is an
   error if the switch then shows another VLAN than the one asked for. Neither
   library compares the numbers when it reads every VLAN over the command line.

## Port status (December 2026)

Python main (`23af0e1`) still behaves the other way in each of these. The rule for
whether a port is on is in `internal/adminmode`, and PORT-1 in `hardware-findings.md`
has what it rests on.

1. **A port that does not say whether it is on** has `admin_unknown`, a field that
   Python does not have, and `gngsw ports` prints "unknown". That is every port over
   NSDP, which Python reports as on, and one whose word or number is not known, such as
   `NA`. Python takes anything but the word for on as off, or on the Plus switches'
   pages anything but Disable as on. If no port has a known word, Go's read fails.
   The switch's own word is in `admin_text`, for `D-Disable` too. The crosslang tests
   leave both fields out (`onlyInGo`).
2. **An unknown word or number for the link** is an error, except when a write or the
   counters need only another port. Python takes it for no link. A write that turns a
   port on or off is confirmed by the plain word only, not by `D-Disable`.
3. **An unknown NSDP speed code** is a link of unknown speed. Python reports no link.
4. **The text that an operator gave a port** is its `description` on the web pages of
   the GS110EMX, GS105PE and GS305EP too, and `name` is null. Python gives it as the
   name on the GS110EMX and GS305EP, and does not read the GS105PE's.
5. **PoE detection status 6, `otherFault`,** is a fault over SNMP. Python reports it as
   unknown.
6. **A flow-control word** that is not known gives null on the command line. Python
   takes any but Enable for off, also Symmetric and Asymmetric, which Go takes for on.
7. **More fields are filled.** The web pages give the set speed, the duplex, the flow
   control and on the S3300 the description, and NSDP the duplex and the flow control.
   Python reads these over the command line and on the GS728TPP only.
8. **`flow_control` is the setting.** On the GS728TPP Python reports what the link does,
   which is Go's `flow_control_active`, a field that Python does not have.
9. **The GS105PE's fake** has flow control off, as the captured page shows. Python's
   has it on.
10. **Turning on a GS110EMX port that is plainly on already** sends nothing in Go, so
   a port with a fixed speed keeps it. Python always sends the form, which sets the
   speed to auto (`_set_gs110emx_port_enabled`). For a port that is off both send it.
   Go's form has the port's description, if there is one, as that of the page's own
   script does, and Go checks that it stays. Python's leaves it out.
11. **The 10G ports of the fakes** have their speed fixed at "10G Full", as in the
   captures: 49 to 52 on the GSM7252PS, 51 and 52 on the S3300, 21 to 24 on the
   M4300-24X. Python's fakes have them on auto. The crosslang
   tests give Python's fakes the same speeds (`FORCED_10G` in `worker.py`).

## The host name on the web pages (December 2026)

Go reads the host name from the system information page of the GSM7252PS, S3300 and
M4300-24X (`ParseXUIHostname`; `onlyGoReads` in `capabilities/matrix_parity_test.go`). All
three captured pages have it in the field `sysName`, and the captures are in both
repositories. Python says that these pages do not have it. The page of the M4300-16X was
never captured, so there Go says that it does not know. Go only reads the field: what the
page's form does with it was never captured.

## Port counters (December 2026)

**Python has to follow.** Two fields of `get_stats` changed their meaning in Go, and
Python main (`23af0e1`) still has the old one. A field now means the same on every
backend, and is null where the switch does not tell.

| Field | Backends | Old meaning, still Python's | New meaning in Go |
|---|---|---|---|
| `rx_packets`, `tx_packets` | SNMP, SSH, telnet | unicast packets | all packets, without errors (over SNMP see below); the old number is in `rx_unicast`, `tx_unicast` |
| `rx_packets`, `tx_packets` | web pages of the managed models | all packets without errors | the same |
| `rx_errors` | NSDP and web pages of the GS110EMX, GS105PE and GS305EP | CRC errors | null; the old number is in `rx_fcs_errors` |
| `rx_errors` | all others | packets with any error | the same |

- Over SNMP `rx_packets` is the sum of `ifHCInUcastPkts`, `ifHCInMulticastPkts` and
  `ifHCInBroadcastPkts`, and null for a port without one of them, or if the sum does not
  fit in 64 bits. By RFC 2863 the `ifHCOut...Pkts` also count packets that were discarded
  or not sent, and the `ifHCIn...Pkts` only those passed on, without dropped ones. That
  the switches count otherwise is assumed, and Go subtracts nothing.
- `rx_fcs_errors` is packets with a wrong checksum and a normal length. The command line
  counts fragments, jabbers and alignment errors apart from it; whether the "CRC Error
  Packets" of the Plus switches include those is not known.
- A counter on a web page must be a plain number as a whole, else it is null. Python takes
  the first digits, so it reads "1,810,482" as 1. No capture has such a cell.
- New fields, which Python does not have: `rx_unicast`, `rx_multicast`, `rx_broadcast`,
  `tx_unicast`, `tx_multicast`, `tx_broadcast`, `rx_discards`, `tx_discards`,
  `rx_fcs_errors`, `rx_alignment_errors`, `rx_too_short`, `rx_fragments`, `rx_jabbers`,
  `collisions` and `link_down_events`. `gngsw stats` has a column for `rx_fcs_errors`.
  Over SNMP `rx_fcs_errors`, `rx_alignment_errors` and `collisions` come from the
  EtherLike-MIB (`dot3StatsTable`), in 4 more walks. Python reads only the duplex there.
- The crosslang tests put Go's numbers back into the old fields and compare those
  (`test/crosslang/counters.go`). They fail once Python has the new fields, but
  not over SNMP for the new meaning of `rx_packets` alone, since Python's fake has no
  multicast and broadcast columns there.

## LLDP neighbours (December 2026)

Python main (`23af0e1`) still behaves the other way in each of these.

1. **The kind of an ID decides how it is read over SNMP** (`lldpRemChassisIdSubtype`,
   `lldpRemPortIdSubtype`). Python takes 6 bytes for a MAC address, unless a port ID is
   printable. So it shows a MAC address made of printable bytes as text, and a chassis ID
   that is a name of 6 letters as a MAC address. Go gives an ID whose kind is missing or
   not known as its octets, `XX:XX:XX`, and also one that is not text.
2. **Only a MAC address is written in upper case** as a chassis ID. Python does that with
   any, also with a name.
3. **New fields:** `remote_chassis_id_kind`, `remote_port_id_kind`, `remote_sys_desc`,
   `remote_capabilities`, `remote_capabilities_enabled`, `remote_mgmt_addresses`, and
   `remote_sys_name_cut`, `remote_chassis_id_cut` and `remote_port_id_cut`, which are true
   if the command line cut the text. Go walks a second table over SNMP for the addresses.
4. **A blank line or one of dashes does not end the table** on the command line, since a
   neighbour can put one in its name. Python leaves out the neighbours after it. A line
   that looks like the prompt, as from a neighbour called `x) #`, still ends the output in
   both libraries.
5. **`error:` and `--verbose` lines of `gngsw`** have a `?` for each control or invisible
   character, spaces for a tab, and their further lines are indented. JSON has such
   characters as `\uXXXX`.
6. **Go's fake** cuts long names on the command line as the captures show, and has the
   web page's hidden columns. Python's shows the whole name.
7. **A web page of a managed switch with a cell twice, or with other rows than its cells
   announce, is an error** (LLDP, ports, VLANs, users and syslog, except the M4300's own
   format of ports and VLANs). Python takes the last of two cells, so that a quote in a
   name on the GSM7252PS can hide, rename or invent neighbours.

## Slice 02 (SNMP read core + virtual substrate)

1. **Truncated-multibyte UTF-8 replacement** (`snmp/parse.go` decodeUTF8Replace):
   Go emits one U+FFFD per invalid byte; Python's `decode("utf-8","replace")`
   collapses an invalid multi-byte prefix to one U+FFFD. Unreachable for real
   device data (ASCII); cross-tests must not construct truncated-multibyte
   name/alias values expecting byte-equal output.
2. **Reader walk order for vendor-conditional walks** (`snmp/reader.go`
   GetPoE/GetMgmtIP): Go walks the vendor column after the standard tables;
   Python's statement order walks it first. Results identical; cross-tests
   compare RESULTS, never request sequences.
3. **`dest_rows` gateway join strictness** (`snmp/parse.go` ParseMgmtIP): Go
   prefix-checks route rows before suffix extraction; Python slices
   unconditionally (admitting garbage keys for out-of-scope rows). Go is
   strictly safer; unobservable for base-OID-scoped walks.
4. **`asString` for `[]byte` VLAN-name SET values** (`virtual/state.go`): Go
   decodes bytes; Python's `str(bytes)` would produce a `b'…'` repr on that
   (unreached) path. Go behaviour is the intended one.
5. **Error TEXT is not byte-identical** (all packages): Go wraps sentinel
   errors with `%q`/`%w` phrasing; Python raises exception classes with `!r`
   phrasing. Error CLASS and the offending-OID-in-message contract are the
   parity surface; exact wording is not. (Also: Python's secret-command
   errors distinguish "could not be run" vs "failed (exit N)"; Go folds them.
   `EnsureSecureFile` prints `0644` (Go `%#o`) vs `0o644` (Python).)
6. **`full_oid`/`FullOID`** exists in both but is uncalled by both transports —
   API-parity only.
7. **Counter64 above 2^63** wraps in Go (`Row.Value` is int64); Python is
   arbitrary-precision. Physically unreachable on this hardware class.
8. **Walk monotonicity guard** (`snmp/gosnmp.go`): Go errors on a
   non-advancing agent ("OID not increasing", wraps ErrSNMP); Python (pysnmp
   `lexicographicMode=False`) has no such guard. Defensive addition; real
   agents and both fakes always advance.
9. **`toIntBestEffort` / `mustInt` reject `[]byte`** where Python's `int()`
   raises anyway (mgmt DHCP mode → UNKNOWN identically) — aligned with Python
   observable behaviour; noted because the internal mechanism differs
   (type-switch miss vs TypeError).
10. **Virtual server `self.port` split** (`virtual/server.go`): Go has
    separate SnmpPort/NsdpPort/HTTPPort/SSHPort/TelnetPort fields; Python
    shares `self.port` between SNMP and NSDP faces (never both bound).
    Spec-mandated improvement (§8.2).

## Slice 03

1. **Read-method casing**: Go's public read methods are `GetVLANs`,
   `GetPVIDs`, `GetLLDP`, `GetMACs`, `GetPoE` (spec §5 casing, matching this
   codebase's initialism style already used by the `VLANInfo`/
   `LLDPNeighbor`/`PoEStatus` type names) where Python's are `get_vlans`,
   `get_pvids`, `get_lldp`, `get_macs`, `get_poe` (snake_case, no
   initialism-casing question at all). Adjudicated at the slice-03 merge as
   a deliberate naming convention divergence, not a parity gap: cross-tests
   must compare behavior, never expect a literal name match across
   languages. (`GetPorts`/`GetStats`/`GetSensors`/`GetMgmtIP`/
   `GetSystemInfo` needed no change -- they were already spec-cased.)
2. **`Snapshot`'s field-read evaluation order** (`snapshot.go`): Go reads
   ports, stats, vlans, pvids, lldp, macs, poe, sensors, then mgmt_ip, in
   that fixed sequential order (matching Python's `snapshot()` statement
   order), but this order is inert: each field's `snapshotDegrade` call is
   independent (no shared mutable state, no field depends on another
   field's result), so reordering the calls would not change `SwitchData`'s
   final contents for any input -- the only externally-observable effect of
   the order is WHICH field's non-capability error (e.g. `ErrCredential`)
   surfaces first when more than one would fail, and that is not a
   parity-relevant guarantee cross-tests may depend on.
3. **`readVia`'s reraise-last semantics**: confirmed (not a divergence) to
   match Python exactly -- "least-preferred backend among those actually
   tried wins" (i.e. the last one attempted chronologically, not the first
   or most-preferred). An earlier D-FAC dossier gloss said "most preferred",
   which was backwards; it was corrected before this slice's implementation
   landed (see commit `9f298b5`), and `dispatch.go`'s `readVia` doc comment
   and `TestReadVia_SkipAndReraiseLast` both pin the corrected (matches
   Python) behavior.

## Slice 04 (SNMP write)

12. **CreateVlan drops Python's unused `force` parameter** (`snmp/writer_vlan.go`,
    facade `CreateVlan`): Python keeps `force=False` on `create_vlan` purely for
    signature symmetry and never reads it; Go omits it. Behaviourally inert.
13. **Clock/sleep injection is a Writer construction option** (`snmp.WithClock`)
    rather than Python's per-call test-only kwargs. Facade surface identical
    (timeouts only), matching Python's facade.
14. **PoERearm timeout errors reuse last-polled status** (`snmp/writer_poe.go`
    `SetPoERearm`): Go's verification error's `After` field carries the
    `before`-snapshot status when a rearm times out; Python performs one extra
    fresh read after timeout, seeing the actual post-timeout device state. Go's
    behaviour is negligible in practice (rearm is rarely interrupted and device
    state usually stabilizes fast) and arguably safer (stale context reuse avoids
    extra I/O). Documented for cross-language conformance suite awareness.

## Slice 05 (NSDP)

1. **`packMAC` fail-fast on an overlong MAC** (`nsdp/protocol.go`): Go's
   `Packet.Encode` returns an error wrapping `model.ErrNSDP` if `ClientMAC`/
   `ServerMAC` is longer than 6 bytes; Python's `struct.pack(HEADER_FORMAT,
   ...)` with a `"6s"` field code silently TRUNCATES a too-long `bytes` object
   to 6 bytes instead of raising (verified directly against the pinned
   interpreter: `struct.pack("6s", b"1234567") == b"123456"`, no exception).
   Both languages match on the short side (zero-pad to 6 bytes). Deliberate
   improvement, not a bug: silently dropping trailing bytes off a MAC address
   on the wire is exactly the class of corruption this codec should refuse to
   produce, and no caller in this codebase ever legitimately has a >6-byte
   MAC to encode. Cross-tests must not construct a >6-byte MAC expecting a
   truncated (rather than rejected) encode.

2. **`PvidTLV`/`VlanMembersTLV` fail-fast on an out-of-range VLAN ID or port**
   (`nsdp/write.go`): Go returns an error wrapping `model.ErrNSDP` up front if
   `vlan` doesn't fit a `uint16` (0-65535) or, for `PvidTLV`, if `port`
   doesn't fit a byte (0-255). Python's `pvid_tlv`/`vlan_members_tlv` only
   fail when the out-of-range value is later packed (`bytes([port])` raising
   `ValueError`, `struct.pack(">H", vlan)` raising `struct.error`) -- same
   outcome (reject rather than silently wrap/truncate), just checked earlier
   and with a different error type/message. Same fail-fast philosophy as
   entry 1 above: no caller in this codebase ever legitimately has an
   out-of-range port/VLAN to encode.
3. **`IPv4TLV` uses Go's stricter `net.ParseIP`, not `inet_aton`'s leniency**
   (`nsdp/write.go`): Python's `socket.inet_aton` accepts abbreviated forms
   (e.g. `"10.1.5"` -> `10.1.0.5`) that `net.ParseIP` rejects, requiring a
   full dotted-quad. Every call site in this codebase always passes a full
   dotted-quad address, so this is a no-op in practice; it fails fast on a
   malformed address rather than reproducing `inet_aton`'s abbreviated-form
   guessing.
4. **`State.ApplyNsdpWrite` uniformly no-ops on a too-short value for a
   known tag; Python's equivalent branches are inconsistent, and for TWO
   tags specifically that inconsistency is an uncaught, thread-killing bug**
   (`virtual/state.go`): Python's `apply_nsdp_write` has no length guard
   before indexing/parsing, and its branches disagree on what a too-short
   `value` does:
   - **PORT_PVID**: `self.pvids[value[0]] = struct.unpack_from(">H", value, 1)[0]`
     raises `IndexError` (empty `value`) or `struct.error` (1-2 bytes) --
     neither is a `ValueError`, so `faces/nsdp.py`'s `_serve` (which only
     catches `ValueError` around `_handle`) does NOT catch it, silently
     killing that one Python mock's serve thread permanently.
   - **IP_ADDRESS/NETMASK/GATEWAY**: `socket.inet_ntoa(value)` on anything
     but exactly 4 bytes raises `OSError` ("packed IP wrong length for
     inet_ntoa") -- also not a `ValueError`, also uncaught, also kills the
     thread.
   - **VLAN_MEMBERS** is the one exception that behaves safely already:
     `parse_vlan_members` explicitly `raise`s a plain `ValueError` for a
     too-short buffer, which `_serve`'s `except ValueError: continue` DOES
     catch -- the write response is silently dropped (client sees a
     timeout) but the thread survives.
   - **DHCP_MODE** never panics/raises in either language for an empty
     value (`value[:1] == b"\x01"` in Python, `len(value) > 0 &&
     value[0] == 0x01` in Go are both safe on empty input) -- but Python's
     comparison is simply `False` for an empty value, so its `else` branch
     sets `Mode="static"`: a spurious mutation from a too-short value, not
     a crash, but still a violation of the same "too-short = no-op"
     contract this entry documents for every other tag. Go's `ApplyNsdpWrite`
     guards this branch with the same up-front `len(value) == 0` no-op
     check as everything else, so an empty DHCP_MODE value leaves `Mgmt.Mode`
     untouched instead of forcing it to "static".

   An unrecovered Go panic from the same out-of-range access in this
   package's background serve goroutine would be strictly worse than even
   the PORT_PVID/IP_ADDRESS case: it crashes the entire process, not just
   one mock's request loop. Go therefore guards every branch's length up
   front and treats a too-short value as a no-op uniformly, regardless of
   which tag -- simpler, and strictly safer than Python's per-branch mix of
   "silently drops the response" (VLAN_MEMBERS), "kills the thread"
   (PORT_PVID, IP_ADDRESS/NETMASK/GATEWAY), and "spuriously mutates state"
   (DHCP_MODE). This only changes how a MALFORMED write degrades; every
   well-formed write's wire encoding and resulting state mutation are
   unchanged.
5. **`UDPClient.ask` resolves its per-exchange read deadline as
   `min(now+c.Timeout, ctx's own deadline, if any)`** (`nsdp/client.go`):
   Python's `UdpNsdpClient`/`AsyncUdpNsdpClient` call `sock.settimeout(2s)`
   (dossier §5.5) unconditionally on every socket, bounding every single
   `recvfrom` at ~2s regardless of any caller-side deadline concept (Python
   has no equivalent of a caller-supplied `ctx` deadline threading through
   the exchange at all). An earlier version of this Go port instead applied
   `c.Timeout` ONLY when the caller's `ctx` had no deadline of its own,
   which meant a caller passing a `ctx` with a large request-scoped
   deadline (e.g. one derived from an HTTP request's own lifetime, several
   layers up) could make a single NSDP exchange block for that entire
   deadline instead of `c.Timeout` -- a real divergence from Python, which
   always caps it at ~2s no matter what. This is now resolved with explicit
   min-deadline semantics (`context.WithDeadline(ctx,
   min(now+c.Timeout, ctxDeadline))`), which moves Go CLOSER to Python's
   behaviour, not further from it: the client's own configured `Timeout`
   now always bounds a single exchange, while a caller-supplied deadline
   SHORTER than `c.Timeout` (or outright ctx cancellation) still takes
   effect exactly as before, since the derived context still closes the
   moment the parent `ctx` does.
   `TestUDPClient_ExchangeUsesMinOfClientTimeoutAndCtxDeadline` pins this:
   a caller `ctx` with a 10s deadline against a black-hole (never-
   responding) fake server still times out within `c.Timeout` (300ms),
   never anywhere near the 10s ctx deadline. This is the settled precedent
   slice 06's HTTP client is expected to inherit for its own per-request
   deadline handling.

## GS110EMX web session and names (December 2026)

These are deliberate, not gaps to close here.

1. **Names are decoded** (`webui/parse_standard.go` cells): Go decodes HTML
   entities in table cells and input values. Python main returns them encoded
   (its issue #23).
2. **A POST does not follow a redirect** (`postOnce` in `webui/client.go`). Python
   refuses only one that asks for the POST again (307, 308) and follows the others
   with a GET (`_check_redirected_post`). No capture has either. For a login Go
   follows a 301, 302 or 303 too (`postLogin`), as it may have to on models whose
   answer was never recorded, but only on the same host. Python follows any redirect
   of a login, so a 307 or 308 makes it send the password again (`_form_login`). The
   GS728TPP's login has the password in the URL of a GET, and Go follows no redirect
   of that. Go follows one of another GET on the same host only.
3. **The MCP server checks Origin itself and ends idle HTTP sessions after an
   hour** (`cmd/gngsw-mcp/main.go`). Python relies on its SDK's checks.

## SNMP and NSDP writes (December 2026)

Python main (`23af0e1`) still behaves the other way in each of these.

1. **VLAN ids and ports are checked before anything is sent**
   (`model.CheckVLANID`, and `checkPort` in `nsdp/writer.go` and `snmp/writer.go`): Go
   refuses ids outside 1-4094 and ports above the registry's port count. That
   count is an upper bound: it is 28 for the M4300-24X, which has 24 ports, so
   25-28 are not caught. A LAG's interface number is refused too.
   `set_vlan_membership` in Python writes it. On the models written through
   Q-BRIDGE its verification then skips LAGs, so it passes whatever happened;
   on the M4300s the switchport check always fails. Python only
   fails when a number does not fit its NSDP field, so it still sends VLAN 0 or
   4095. NSDP port 0 is worse: `ports_to_bitmap`
   (`protocols/nsdp/parsers.py:108`) then sets the bitmap's last bit, a port
   nobody asked for.
2. **A PoE cycle that fails puts the port back as it was**
   (`snmp/writer_cycle.go` restorePoE), also after a cancelled context, and the
   error says whether PoE is on. Python leaves the port off without saying so
   (`snmp_write.py` _poe_rearm). Go also refuses to cycle a port that has
   no PoE status.
3. **`SetMgmtIP` over SNMP is refused when it could not be verified**
   (`MgmtIPWriteRefusal` in `snmp/writer_vlan.go`, from the registry's
   `SNMPReportsMgmtIP`): the M4300-16X does not report its netmask, and the
   M4300-16X, GSM7252PS and S3300-52X do not report their gateway. Python
   sends the write and then always fails verification (`snmp_write.py`
   set_mgmt_ip). The capability tables differ to match: Go says unsupported for
   these three and unverified for the never captured M7300 and XS748T, where
   Python says supported (`deliberateDifferences` in
   `capabilities/matrix_parity_test.go`). Python's fakes still serve the
   missing fields (`_KNOWN_MGMT_IP_DIVERGENCE` in
   `crosstest/python/cc3_read_diff.py`).
4. **A cancelled context ends a pending NSDP request** (`nsdp/client.go` ask),
   and the wait for a turn or for the port. Python's async client does this
   through asyncio; its sync client has nothing to cancel with.
5. **NSDP turns need no time limit of their own** (`nsdp/turns.go`). Replies are
   matched and requests take turns as in Python #46 (`d4e885d`). Python also
   raises if whoever has the turn can never finish, because its event loop is
   blocked, and starts afresh in a forked child. Neither can happen in Go. The
   name of a switch is looked up within the timeout; in Python that has no limit.
6. **A second program gets the NSDP port** (`nsdp/turns.go`). A program that sends
   one request after another has the port free for well under a millisecond in
   between, and the other one looks every 20 ms, so it can fail after 10 s. Go
   leaves the port free for 40 ms after each half second of requests. Python does
   not. In Go those 10 s are also shared by all requests in line; in Python each
   waits anew when its turn comes.

## Writes that cannot be read back (January 2027)

1. **If a switch accepted a change and only reading it back fails,** the error of every
   backend says so and wraps `ErrNotReadBack`. Python raises the bare error of the read over
   SNMP, NSDP and the command line. The class of the error is the same, so gngsw ends with 1 in both.
   Go only says that the change was sent if the command line gave the answer to another command
   meanwhile. For the web pages see point 5 of the next section.
2. **After a lost answer to creating or deleting a VLAN over SNMP** the VLANs are read once. If
   the change is there it is no error, else the error says what was read. Python raises the
   error of the request.
3. **A VLAN membership that takes several SNMP requests** and stops between them: the error names
   those that were accepted. Python's does not.

## HTTP writes (December 2026)

Go is right and Python main (`23af0e1`) wrong in each of these.

1. **PVID writes on the M4300s, GSM7252PS and GSM7228PS:** Python calls them supported,
   but its writer needs a `hash` their page does not have, so it always fails. Go writes
   that of the GSM7252PS and refuses the others: see the next section. Those three rows are
   in `deliberateDifferences` in `capabilities/matrix_parity_test.go`.
2. **The M4300 service port `0/15/1`** is left out of the MAC table. Python
   reports it as port 1 (`parse_m4300_macs`).
3. **Reboot on the GS110EMX** is refused as unsupported: the form of its restart
   page was never captured. Python fails looking for a hash.
4. **A port the switch does not have** is refused by every write with a config
   error, before anything is sent. Python sends the write, and passes when it asks
   for what a missing port reads as: PoE off (`_poe_admin`), an empty description
   or no VLAN membership (GS728TPP), any power cycle on a GS305EP, or a PVID on a
   GS105PE, whose fakes both store it. Where Python
   does refuse, it says unsupported or unexpected page instead.
5. **Errors after a write** say what is known of it: that the switch accepted the
   change but it could not be read back (`errUnverified`), or, where nobody has
   recorded what a good reply looks like, only that it was sent
   (`errSentUnverified`: the Plus models, but for the GS305EP's PoE, and the
   GS110EMX's name). Python says
   something only for VLAN membership, for creating and deleting VLANs on the
   GSM7252PS, for a web reboot, and when the session or the connection was lost. Refusals in the
   switch's reply are reported for syslog removal and the GS110EMX port and name writes.
6. **The GS305EP's PoE pages** follow another project's captures of a real one, in
   the parser and in the fake (`webui/poe_gs305ep.go`, `virtual/web_gs305ep.go`).
   Python's `parse_poe_status` and its fake have an invented table instead, with
   the power in milliwatts, so Python can read no real GS305EP, nor either library
   the other's fake. Go also reads the configuration, sends the port's settings
   back with a PoE change where Python's `poe_apply_form` sends fixed ones, refuses
   the change if the switch could not read them itself, and needs the answer
   `SUCCESS`. Its capability table has a caveat for every web
   operation of the GS305EP (`caveatsOnlyInGo` in
   `capabilities/matrix_parity_test.go`).

   The same goes for `dashboard.cgi`, `portStatistics.cgi` and `vlan.cgi`, which Go
   reads as a GS308EP sends them (`webui/parse_gs305ep.go`, `webui/vlan_gs305ep.go`;
   WEB-1 in [hardware-findings.md](hardware-findings.md)). Python has invented tables,
   and three invented pages for the VLANs and PVIDs. So Go reports the names of the
   VLANs and gives a new one its name, which Python does not. Go refuses to take a
   port out of the VLAN of its PVID, to delete that VLAN, the voice VLAN or VLAN 1, to
   set the PVID of a VLAN that the port is not in, and to create a VLAN that exists,
   without a name, or with one that is not plain ASCII or could break the page. If the
   page marks no PVID for a port, Go reads the VLANs, but refuses to read the PVIDs or
   to change anything. That state was never captured.
7. **A port in the switch's host** is used for the web UI (`backend_http.go`
   httpHost), and IPv6 addresses get their brackets. Python's `_http_host` always
   adds `:49152` on the M4300-16X, giving `host:8161:49152`, and adds no brackets.
   A host no URL can be made from is a configuration error in Go. SNMP uses the port too,
   as in Python with net-snmp; one that is no number from 1 to 65535 is an error,
   whatever the backend. NSDP leaves it out. SSH and telnet are refused with one that is not
   their own, as their usual port there can be another machine behind a port forwarding, and
   it would get the password. `WithSSHPort`, `--ssh-port` and `ssh.port` in the inventory say
   the port, and the same for telnet. A recording that names no backend leaves SSH out then and says so,
   but if an SSH host key is pinned it is refused, over any network backend, as it could not check that key. Python looks up
   a host of the name `host:8161`, and has no way to say the port of SSH or telnet.
8. **Power cycling on the GS728TPP** (`webui/writer.go` goaheadPoERearm) puts the
   port's PoE back as it was when a step fails or the call is cancelled, and says
   how the port was left, as over SNMP. One step differs from SNMP: there Go waits
   until the port is seen to be off (detection and link) before turning it on
   again, while here it only reads the off setting back. Python's `_goahead_poe_rearm` can leave it
   off and not say so. `ClearPoEFault` is done once the port is out of FAULT, as
   over SNMP; Python's waits for a port that delivered power to deliver again.
9. **An on/off value nobody has seen is an unexpected page**, not "off" or "on":
   `adminEnable`, `adminState` and `taggingMode` on the GS728TPP, the FASTPATH PoE
   admin mode, and Physical Mode and DHCP mode on the GS110EMX. Python takes them
   for the default (`parse.py:321`, `:1347`, `:2784`, `:2957`, `:3026` and `:3088`
   in `35afa4a`), so a write can look verified, and renaming a GS110EMX could turn
   its DHCP off.
10. **A write answered by the login page fails** (`Writer.apply`, `isLoginPage`),
    as does one answered by something that is not a FASTPATH page, or by anything
    but SUCCESS for a GS110EMX port. The error says that it is not known whether
    the change was made, and the next call logs in again. Python does the same for
    the login page (#18), but passes over the other two; its
    `_check_gs110emx_apply` (`http_write.py:738`) is never called.
11. **A membership page that names no VLAN**, of a GS105PE or a managed model, is
    refused by `GetVLANs` and by a membership write. Python takes it for the VLAN it
    asked for (`_check_membership_is_for` and `_check_fastpath_membership_is_for` in
    `http_read.py`, `_require_fastpath_membership_for` in `http_write.py`), so a
    write can give that VLAN the members of another one.
12. **A host with an `@` in it is refused** (`model.CheckHost`), because what
    precedes it may be a password. Python looks the whole string up and prints it.
    The MCP server's `list_switches` still lists such a switch, without that part,
    and does not print a host that is not a string; Python's prints both.
13. **A GS105PE with firmware V1.6.0.17** has a column with the port's description
    on `status.cgi`. Go reads both forms (`ParseGS105PEPortStatus`), gives the
    description as such, and refuses other columns and a status or speed
    that it does not know. Python's `parse_gs105pe_port_status` reads one column too
    early there: it reports every port as down and enabled, without an error.
14. **Logins that do not hold are limited** (`webui/client.go` requestDone): after
    three in a row whose first request got the login page, the client stops logging
    in for a minute, and then tries one login a minute until a request works.
    A GS728TPP write that is refused is not counted. Putting a port's PoE back
    after a failed power cycle is not limited. Python logs in again each time,
    without a limit.
15. **A table with fewer rows than it says is an error** (`checkXUIRows` in
    `webui/parse_xe.go`), in the reads that a write makes, before and after it, on the
    managed models: VLANs, PoE, port on or off, speed and flow control, syslog. Every
    field name has the number of rows in it, and every captured page agrees with its
    own. Python (`parse_xui_list_page`,
    `parse.py:2481`) skips a row that it does not recognise, so a port or VLAN is
    missing without a word, and a VLAN that exists can be created again.
16. **The management address of the GS110EMX** can be set over HTTP (`setGS110EMXMgmtIP` in
    `webui/gs110emx_address.go`; MGMT-1 in docs/hardware-findings.md). Python refuses it for want of a
    form of the managed models, though it sends the same form for the name (`_set_gs110emx_hostname`).
    Go sends nothing if the switch has the values.
17. **What can never be a switch's address, netmask or gateway** is refused with `ErrConfig` before anything is sent,
    on every backend and in a dry run of gngsw (`internal/mgmtip`): `10.1.5`, the mask 1.2.3.4, the gateway 224.0.0.1,
    the switch's own new address as the gateway, or an empty one. The gateway 0.0.0.0 and one in another network pass.
    So the address 0.0.0.0 is refused too: `0.0.0.0 0.0.0.0 0.0.0.0` over the command line (`network parms`), which
    went out before and which a GSM7252PS or S3300 perhaps takes to clear its address; nobody has tried it.
    Python sends most of them, and over NSDP raises an `OSError` for text that is no address.
18. **A value on the GS110EMX's and GS105PE's system page ends at the quote that began it** (`namedInputValue` in
    `webui/parse_gs110emx.go`). Python's `_named_input_value` ends it at the first quote of either kind, so it reads
    `value="tim's switch"` as `tim`. If the value has the quote that began it, not escaped, its end is not known. Go
    then gives an error where the name is needed: to read it, and to set the GS110EMX's address, which sends it back.
    Whether a switch escapes them was never seen.

Known gaps, in both languages. Each needs a capture from a real switch:

- The GS305EP's VLANs: a page of its own, any in another VLAN mode or with a voice
  VLAN, and any answer to a change.
- What the GS305EP and GS105PE answer a write with, except for the GS305EP's PoE.
  Only their login page is recognised.
- The login pages of the M4300s, and what they, the other FASTPATH models, the
  GS305EP and the GS105PE send for a session that has expired. A GS308EP in
  py-netgear-plus sends a script that opens `/login.cgi`. Both libraries take the
  same answer from a GS305EP or GS105PE for the login page.
- A refusal from the GS110EMX's port and name pages, and its reply to a rename.

## The PVID on the web page of the managed models (December 2026)

Ported from Python #48 (917750d), which is not in its main branch. The request and the
verdicts are the same: the GSM7252PS is supported, the S3300 and M4300-24X were never tried
and are refused before the login, the M4300-16X's page is not known. See PVID-1 in
`hardware-findings.md`. Go is stricter in these points:

1. **A port in a LAG** is refused, also with force. Python sends the change; nobody knows
   what the switch does with it.
2. **The Current PVID** of the GSM7252PS must follow. Python also accepts 0 there, which was
   seen only on ports in a LAG.
3. **Afterwards the whole page is compared,** also the other ports, but for the columns that
   show what is in effect. Python looks at the row of the port.
4. **S3300 and M4300-24X,** when written with the writer itself: a port with tagged VLANs needs
   force, and a VLAN that the port is not in is refused. Python sends both.
5. **On the GSM7252PS nothing checks whether the port is a trunk,** in either library. Go says
   so: gngsw before and after the change, and the MCP tool in the `warnings` of its result, if
   the change was sent.

## Command-line backend and gngsw (December 2026)

Each is a bug Python main (`23af0e1`) still has.

1. **The SNMP community prompt follows `--backend`**
   (`cmd/internal/resolve/resolve.go` usesSNMP): Python asks for a community
   whenever the model has SNMP, even with `--backend http`
   (`cli/resolve.py:119`, `:171`). Both ask for `identify`, which always uses
   SNMP.
2. **Command-line operations on one Switch are queued** (`backend_cli.go`
   runCLI): Python lets two threads write to one shell at once
   (`transport/cli/session.py` `ShellTransport` has no lock). Go also leaves a
   configuration mode when the caller's context ends during a write.
3. **A dead command-line session is replaced** (`backend_cli.go` runCLI): a
   read is repeated once on a new session. A write is never repeated; its error
   says the outcome is unknown. Python too replaces the session now (#38), but
   repeats no read.
   A wait for an answer ends in Go after half an hour, a file copy after two hours, the
   login after two minutes and a reload after five (`fastpath/prompt.go` limits), also if
   the switch keeps sending, for instance log lines. When the caller's context ends, a
   "show" command gets 2 seconds more, a file copy 2 minutes and any other command 20
   seconds, so that a session whose answer came can still clean up. Connecting and logging
   in end at once. Python counts 10,000 reads instead (`_MAX_READS`), which
   can take hours if log lines come one by one, and can also cut off a long table that
   comes in small pieces. All these times are chosen, not measured.
   A call that Close cuts short fails and opens no other session. A write
   cancelled once under way says that the change may have been made.
4. **A failed certificate copy does not leave HTTPS off**
   (`fastpath/cert_scp.go`): Go turns it back on, reads `show ip http` to check,
   and otherwise returns an `HTTPSOffError`, which says OFF only if the switch
   does and otherwise UNKNOWN. Nothing is changed if the first read of that page
   fails. HTTPS that was off stays off after a failed copy, but is on after a
   successful one, as in Python. The error names the files that were
   copied, and hides a password in the SCP source. Python stops with HTTPS off
   (`cli_write.py:107` deploy_certificate_scp). A copy also needs the switch's
   success message, and `write memory` the answer "Configuration Saved!"; any other
   is an error, and only a question about saving gets a "y". Python accepts a
   bare prompt for both, and answers every question (`transport/cli/session.py` run_scp_copy,
   run_write_memory).
5. **Text that could carry a second command is refused** (`fastpath/input.go`):
   control characters, `?`, anything outside printable ASCII, text that looks
   like a prompt, quotes, and spaces where one word is expected. Passwords may
   not contain a control character. The directory of an SCP copy has to begin with "/":
   without it `scp://user@hostdir/…` names another host, which would get the password. For the same reason its source has no "/"
   before the "@", as in `scp://user@host` or `DOMAIN/user@host`. Python formats the text straight into the
   command (`cli_write.py`), so a
   line break in a VLAN name runs whatever follows it.
6. **A refused read is an error** (`fastpath/reader.go` show): Python parses
   the refusal as an empty table, or as all-unknown values (`cli_read.py`),
   except for the PoE table and budget. MAC, LLDP and syslog tables may be empty,
   and no capture shows what is printed then, so there only the refusals in
   `rejectionRE` are errors. A management service whose line is missing, or says
   neither on nor off, is an error too (`fastpath/parse.go` serviceState); Python
   reports it as disabled (`protocols/cli/parse.py` parse_services). The same goes for
   another word on the web pages of the services (`protocols/http/parse.py`).
7. **Power-cycling PoE on an empty port succeeds** (`fastpath/writer.go`
   CyclePoE): Go uses the rule the SNMP and HTTP backends already use in both
   libraries. Python's command-line backend waits for power that cannot come and
   fails (`cli_write.py:677`).
8. **MCP tool descriptions say when force is needed** (`cmd/gngsw-mcp`):
   Python's say every disruptive write needs `force=true`, that `snapshot`
   picks a backend per field and that `remove_syslog_collector` is command-line
   only (`mcp/server.py`). None of that is what either
   library does.
9. **An interrupted write is cleaned up** (`cmd/gngsw/write.go` interruptible,
    `cmd/gngsw-mcp/shutdown.go`): the first Ctrl-C or SIGTERM cancels the write
    and lets the library clean up, and the second kills. What is put back is up
    to the operation: a PoE cycle over SNMP, or over HTTP on the GS728TPP, puts
    the port back as it was, and a certificate copy turns HTTPS back on. After a signal, or when its client
    hangs up, the MCP server lets a running write finish, within the limits in
    `cmd/gngsw-mcp/doc.go`. Python
    installs no handler for either command, so a signal can leave a PoE port off.

10. **`gngsw record`** (`record.go`, `internal/recording`) is in Go only: it records what
    nobody has seen of a switch, by reading only, see `recording.md`, also for what a web login may do. `capture` is as in
    Python, with a snapshot and an SNMP walk.
11. **`--dry-run` refuses what the change itself would be refused for without asking the switch**:
    a VLAN 5000, port 0, a backend that cannot do it on this model, a protected port or an `ip set`
    without `--force`. Text and exit code are those of the change, after "DRY-RUN: this would be refused:".
    Go runs the write of the library up to its first request (`Switch.DryRun` in `dryrun.go`), so there is
    no second list of checks. If nothing is refused, a note on standard error says that the switch was not
    asked. The switch's passwords and communities are not read or asked for; Python asks for a read community
    that is not given. Its `do_write` (`cli/safety.py`) never calls the library in a dry run: it prints that it
    would do it, with exit code 0, whatever the arguments, and only its argument parser refuses anything.
    Without `--dry-run` Go refuses these before the question, and Python after the answer.
    For that the web UIs' writer refuses a port outside 1 to the model's port count before it reads a page, as
    the other backends do (`guard` in `webui/writer.go`). Which of the rest a page has only the switch can say.
    The MCP servers have no dry run in either language.

## Speed, flow control and description of a port (December 2026)

What each rests on is in PORT-2 in `hardware-findings.md`.

1. **A forced speed or flow control that the port plainly has already** is not sent
   again (`SetPortSpeed` and `SetFlowControl` in `fastpath/writer.go` and
   `snmp/port_settings.go`, `SetPortSpeed` in `webui/writer.go`). Python sends it, which drops the link for nothing. Both always
   send `auto`, since a port limited to some speeds looks the same.
2. **Flow control on an M4300** is turned on with `flowcontrol symmetric`, as in its
   manual. Python sends `flowcontrol`, and its fake refuses the longer form. Go's fake
   takes both.
3. **2500 Mbit/s** is sent as `2.5G`, read back as such, and accepted by `gngsw speed` and
   `set_port_speed`. Python sends `2500`, reads "2.5G Full" as 2 Mbit/s and refuses
   `2.5G` as a rate.
4. **After such a change over the web** Go tries for up to about 50 s to read it back if it
   gets no connection, since the link may be down. Python tries once.
5. **`gngsw speed` and `gngsw flow-control` warn** that the link drops.
6. **The web UIs** of the M4300s, S3300, GSM7252PS, GS110EMX, GS305EP and GS105PE take a
   speed, and all but the GSM7252PS flow control (`webui/port_settings.go`). Python has
   the speed on the GS728TPP only, and flow control on none. None of it was tried on a
   real switch, and the capability table says so, for the GS728TPP too.
7. **A member of a LAG** is refused without force, over the command line and the web UIs of
   the managed switches, and over SNMP. Python does not look.
8. **Over SNMP** Go sets both on the GSM7252PS, S3300 and M4300, in Netgear's port table
   (`snmp/port_settings.go`), and reads `speed_config` and `flow_control` from it. That
   follows the MIB: nobody has seen the table on a switch. So a change goes over SNMP only
   if SNMP is named, although it is the default backend. Without a name Go refuses, as Python
   does, and lists the backends that can be named. Go refuses a dry run too. Python refuses
   both over SNMP in any case, and gives null.
9. **The description over the web** can be set on the S3300, GS110EMX and GS305EP too
   (`SetPortDescription` in `webui/writer.go`). Python has it on the GS728TPP only. Go
   refuses a text that is too long for the page or has a character that no capture shows. See
   PORT-3 in `hardware-findings.md`.
10. **A space in any form for the GS110EMX** is sent as `%20`, in a description and in the
    switch's name (`set_hostname`) alike. Python sends `+` in the name. That the script of
    the port page sends `%20` is inferred from Python's note that it URL-encodes the text, and
    neither was tried on a real switch.

## Pages that show another item (December 2026)

A command line that has got out of step gives the answer to an earlier command. Go
refuses, with `ErrCliWrongAnswer` (also an `ErrCliCommandRejected`), a page that
names another item than the one asked for, or none; Python takes it (`cli_read.py`
get_vlans, `cli_write.py` set_port_description).

- `show vlan <id>`: the page must name that VLAN and no other, and have one name
  line. All reads of VLANs use it, and so do the checks around a write. ASSUMED for
  the S3300, whose page was never captured. Python reports the VLAN under the
  number on the page, with the name from the list.
- `show port description <port>`: its `Interface` line must have that port. ASSUMED
  for the M4300s and the S3300: only the GSM7252PS's output was seen.
- Every table must have the header of its command, and the lists of ports, PVIDs and
  VLANs at least one row. Python gives an empty list for another command's page, and
  for a MAC, LLDP or collector table that is missing. Go refuses that as well, since
  every capture has the header. No capture shows a MAC or LLDP table without rows.
- After such an answer Go closes its session and opens a new one for the next
  operation. A read on a session from an earlier operation is repeated once on a new
  one, a write never. Python goes on with the same session.
- A configuration command answered with text that is not a known refusal counts as such
  an answer too: a late echo of `interface 1/0/2` does not mean that `shutdown` was
  refused. Once a command that changes something was sent, Go's error says to read the
  setting back, even after a refusal, which can be late as well. Python calls all of
  these rejected commands.
- A copy of the whole prompt line between two rows of a table, see the next section.
- `show interface ethernet <port>` names no port in any capture, so neither library
  can notice counters of another port. No other command names an item.

## Text that looks like the prompt (December 2026)

A switch prints text that others chose: the name of a neighbour in `show lldp`, which any
device on a port can send, port descriptions, log lines, a login banner. Go learns the
exact prompt when a session starts, and takes only the whole last line for it
(`fastpath/prompt.go`). An answer starts at the echo of its command.

Python ends an answer wherever the text so far ends in `) #`, `) >` or the like
(`_PROMPT_RE` in `transport/cli/session.py`). With a neighbour called `x) #`, and a read
that stops after that row, it returns a list without the rows below, and says nothing.
Each later command then gets the answer to the one before: a configuration command that
the switch refused is reported as done, and the error comes with the next one. The login
on a console has the same pattern (`console.py`). To have the same as Go, Python would
need:

- the prompt learned in `setup()`, from the text before the echo of its own command, and
  compared as a whole line. `hostname` can change it;
- an answer that begins at the echo of its command. A prompt and other text before that,
  or a prompt inside the answer, means that the session is out of step: an error, and no
  further command on it;
- without an echo, the prompts counted in `setup()`, and after `configure` or `vlan
  database` a prompt that names a mode, before anything is changed.

Not excluded in Go: if the switch prints a line break inside a name, which nobody has
tried, a neighbour can copy the whole prompt line. A read that ends just there gives a
list that is too short, without an error. What is left of it then stands before the echo
of the next command, which usually fails for that. It does not if the name also copies
that command and an answer to it. That is why Go looks before each write on an older
session, after a command of its own, whether anything still comes within 0.2 s. If so, it
takes a new session. Text that comes later than that, or in the middle of a write, is not
caught by this.

A switch that echoes nothing gives Go much less to go by. An answer then is whatever comes
before the next prompt, so one left over is taken for the next command's. Only these
checks remain: the 0.2 s of silence, the prompt with a mode after `configure` and `vlan
database`, the text that `write memory` must print, and what a parser notices in a table.

Whatever a switch prints before the "(" of its prompt, other than one `*` or `!`, is not
known to Go. If it is there from the start, the login fails with an error that quotes what
came. If it appears later, the command that it follows times out, and if that was a write,
the error says that its outcome is not known.

If the echo of a `show` command is not recognised, but its answer ends in the exact prompt
and nothing more comes for a second, Go takes it, unless there is another prompt in it or
the echo of an earlier command. A write fails
then, with an unknown outcome. That could happen to a long command, if a switch draws it
again at column 80. To give it no reason to, Go tells the switch over SSH that the terminal
is 500 columns wide, and over telnet if the switch asks (NAWS). Python says 80 over SSH and
refuses the question over telnet. Whether any switch looks at the width is not known.

Measured: the whole prompt of the S3300, that it is not cut at 25 characters, and that
the command stands right after it. Not captured: the echo itself on any model, how a long
command is broken, the prompt after `hostname`, a mark for unsaved changes before the
prompt, and the words for the VLAN and interface modes. So Go finds out about the echo in
each session, and accepts any mode in brackets and a mark that comes and goes. The 0.2 s
and the second are chosen, not measured.

Go hangs up without `logout`, as Python does. A switch may ask about unsaved changes at a
`logout`, and nobody has recorded what it does when the connection just ends.

## Numbers out of range (December 2026)

Python main (`23af0e1`) checks none of these, except VLAN ids on the GS110EMX's web
page (#42).

1. **The web UI and command-line writers refuse a VLAN id outside 1-4094 before
   sending anything**, as SNMP and NSDP do (`model.CheckVLANID`). Python sends it
   (`create_vlan` in `cli_write.py` and `http_write.py`), or reads the VLAN table
   and says that the VLAN does not exist. The GS728TPP's own page allows PVID 4095; both
   libraries refuse it, as the switch does not list such a VLAN. It allows no VLAN
   4094, which is left to the switch to refuse.
2. **The command-line writer also refuses** a port outside 1 to the registry's port
   count, a syslog port outside 1-65535 and a forced speed below 1
   (`fastpath/writer.go`).
3. **An argument that is refused before anything is sent matches `ErrConfig`** on every
   backend, besides the kind it had (`model.ArgumentError`): ports, VLAN ids, names,
   descriptions, speeds, syslog ports and severities. The texts are the same as before.
   Python raises `SnmpError`, `NsdpError`, `HttpError`, `CliCommandError` or `ValueError`,
   and `ConfigError` only for some. A refusal that depends on what the switch holds, such
   as a VLAN that does not exist, is no `ErrConfig` in Go either. Nor is a value that other
   switches have, such as the PoE priority medium on a GSM7252PS: `ErrUnsupportedCapability`.
4. **A VLAN mode other than tagged, untagged and excluded is refused** (`VlanMode.Check`).
   In Python `VlanMode` is an enum, so there is no such value. In Go it is a string, as are
   the PoE priority, power mode, limit type and detection type. A word that no switch has
   is refused there too, and so is a power limit outside 3000-100000 mW, before anything
   is read.
5. **A forced 1000 Mbit/s over the command line is an `ErrUnsupportedCapability`**, as it is
   over SNMP and on the web pages that do not offer it. It still matches
   `ErrCliCommandRejected`, which is what Python raises (`CliCommandError`).

## Trunk ports and general mode (December 2026)

Python main (`8128311`) does not have this.

1. **A trunk port needs force for a PVID or membership write over SSH and telnet**
   on the M4300s and S3300 (`guardTrunk` in `fastpath/writer.go`). That write first
   sends `switchport mode general`, after which the port follows its general-mode
   VLAN lists and can drop out of the VLANs it carried. Go refuses with
   `ErrProtectedPort` before it changes anything. Python
   (`cli_write.py`, `set_vlan_membership` and `set_pvid`) goes ahead.
   - The mode is worked out, not read. `show running-config interface <port>` prints
     it, but no output was saved, so it is not used yet (`docs/hardware-findings.md`,
     TRUNK-1). On the M4300s a port counts as a trunk if it is tagged in a VLAN and
     `show vlan port all` has ingress filtering on. In the captures of both, that
     column is Enable for all 32 access and trunk ports and Disable for the 8 general
     ones. A general port with filtering turned on is therefore refused too.
   - On the S3300 the column is Disable for all 52 ports, also for the uplinks, whose
     mode was never read. So every port that is tagged in a VLAN is refused there.
   - Output that could hide a tagged VLAN is refused as well, with
     `ErrCliCommandRejected`: every `show vlan <id>` page must have exactly one row
     for the port, with only the captured words, and the list must have as many VLANs
     as its "VLAN Entries Currently in Use" line says. A page of another VLAN is
     refused by every read, so also with force.
     Reading VLANs checks only the VLAN's number and that there is one name line, and
     skips such rows, as in Python.
     Without that line the number is not compared. All three captures have it, but
     Python's fake does not print it.
   - ASSUMED: that a stack names its ports `1/0/1`, `2/0/1` and so on in these
     tables. The guard looks only at the row with the full name of the port that is
     written, which is always one of unit 1. No stack was captured. Other reads,
     and the check after a write, still take `1/0/1` and `2/0/1` for the same
     port, as in Python.
   - ASSUMED: that the S3300 lists every port on each `show vlan <id>` page, as the
     M4300s and the GSM7252PS do. No such page of an S3300 was saved. If it leaves
     ports out, writes to those ports need force.
   - Measured over SNMP, on both M4300s: in general mode the general lists decide
     the membership. ASSUMED: that the CLI command has the same effect, and has it on
     the S3300 too.
   - Not measured: whether filtering goes off when a trunk enters general mode. If it
     stays on, the next write to the same port needs force again. The fake turns it off.
   - Not refused: a port without tagged VLANs, which is an access port or a trunk that
     carries only its native VLAN, though it can leave its VLAN for VLAN 1 as well;
     and members of a LAG, which are not recognised.
   - The other backends are not guarded. A membership write over SNMP on the M4300s
     changes the mode too, but keeps the port's other tagged VLANs and checks every
     VLAN. A PVID write over SNMP sends no mode and reads back only the PVID; what an
     M4300 does with it on a trunk is unknown. SNMP on the S3300 and the web pages
     write one VLAN's members and send no mode. NSDP models have no such modes, and
     the GSM7252PS has none either.
   - `gngsw` warns of general mode on stderr before such a write, also with `--yes` and in
     a dry run. So it does before turning on a GS110EMX port over the web, which can set
     its speed to auto. Python's CLI has neither warning. Where both have one, such as that
     the private key crosses the network unencrypted, Python shows it only with the question
     (`cli/safety.py` `do_write`), so not with `--yes` or in a dry run. Go always does.
2. **The fake's `show vlan port all` has ingress filtering on for access and trunk
   ports**, as captured. Python's prints Disable for every port, so on its
   fake M4300s Go sees no trunk and does not refuse the write. Go's `show vlan`
   starts with the captured "Maximum VLAN Entries" and "VLAN Entries Currently in
   Use" lines on those models; Python's has only the table.

## Saving the configuration (December 2026)

Compared with Python PR #35, which is not in Python main yet.

1. **Status reads are paced from start to start** (`snmp/saveconfig.go`): at
   most 4 a second for the first 10 s, then 1 a second, counting the read before
   the request. Python pauses 0.05 s after each read. That came to about 4 a
   second on real hardware only because each of its reads took about 0.2 s; a Go
   read takes milliseconds, so the same pause would give about 20 a second. The
   S3300 showed `savingInProcess` for at least 0.43 s, so a read every 0.25 s
   sees it at least once, if the answers come promptly and none is lost. A lost
   read is repeated only after 10 s; the save is then usually reported as not
   confirmed, never wrongly as confirmed. `FastInterval` and `PollInterval` therefore mean the
   time between read starts, not a pause. The first read after the request also
   comes later than Python's, so the result often lists 2, 3 where Python's
   lists 3, 2, 3.
2. **An old `savingFailed` is not blamed on the new save at once**
   (`saveWatch.observe`): if the status read failed before the request and
   nothing else since, Go keeps reading until `Settle` (3 s) is over. Python
   raises at the first read, so it reports a good save as failed if the switch
   is slow to react or only the retried request reached it.
3. **The messages allow for a repeated or unseen save.** The SNMP client sends
   the SET again if no answer comes. Python says that nothing was saved if the
   switch refused it; Go says that an earlier request may have been carried out.
   For an unconfirmed save, Python's text says it may have finished before the
   first poll; Go's says it may have fallen between polls or into a late or lost
   answer.

## Turning services on and off (December 2026)

Go has `set_service` (`Switch.SetService`, `gngsw set-service`) for HTTP, HTTPS, SSH
and telnet over the command line of the GSM7252PS and both M4300s. Python has no
service writes, on purpose: `ip ssh ?` and `ip telnet ?` gave "Unrecognized command"
when it looked for them (`docs/superpowers/specs/2026-08-02-snmp-surface-findings.md`
there). It asked in configuration mode; NETGEAR's manuals put the commands in
privileged mode. The same notes show `ip http secure-server` in the running
configuration of a real M4300, which is the only evidence from a switch. Neither
library has run the commands on one, see SERVICES-1 in
[hardware-findings.md](hardware-findings.md). To have the same, Python would need:

- the commands in privileged mode, sent once, with any output taken as an error;
- to know what a session runs over, so that it can refuse to cut itself off;
- to refuse to turn off the last service that lets anybody in, with an error of its
  own kind;
- to read the state back, and to say that the outcome is not known if it cannot;
- the lines that say that nobody gets in although a service is on, such as "Allow New
  Telnet Sessions" and "Keys Present", which its parser ignores.

## Showing the HTTPS certificate and the SSH host key (December 2026)

Go has `get_https_certificate` and `get_ssh_host_key` (`Switch.GetHTTPSCertificate`,
`Switch.GetSSHHostKey`, `gngsw https-certificate` and `gngsw ssh-host-key`). Python has
neither. Both libraries accept any certificate and any host key on their other
connections by default; see the next section. To have the same, Python would need:

- to connect without a login, and to accept old TLS versions for this one connection
  only, not for its web client;
- an error of its own kind for "could not be read" (refused, timed out, SSL 3 only),
  since that does not mean that there is no certificate or that HTTPS is off;
- an MCP tool that takes only the name of a switch in the server's own inventory, so
  that a client cannot use it to scan ports.

That the GSM7252PS speaks TLS 1.0 at most, and the M4300-24X only 1.2, is from their web
pages; for the S3300, M4300-16X and GS728TPP the versions are assumed. Neither new
function was run against a switch.

## SSH host keys and login keys (December 2026)

Go has `get_ssh_host_key_status`, `generate_ssh_host_key` and `delete_ssh_host_key`
(`Switch.GetSSHHostKeyStatus` and so on, `gngsw ssh-host-key-status`) for the GSM7252PS and
both M4300s. Python has none of them. The evidence is KEYS-1 in
[hardware-findings.md](hardware-findings.md): the commands are from manuals, and neither
library has run them on a switch. To have the same, Python would need:

- "Keys Present" from the SSH page and from `show ip ssh`, where "None" means no key, an
  empty value that it is not known, and a missing line or another word is an error;
- to refuse both changes while SSH is on, and so over SSH;
- to refuse to replace a key, since the switch shows nothing that could prove it: delete
  first, which always needs force, then generate;
- to refuse to generate one without force on a stack, or if the keys are not known;
- to refuse to turn SSH on while a key is being generated;
- to send the command once, wait with a limit, and then say that the outcome is not known;
- to say after each command that SSH is off, which keys were last read, and what to do.

Go also has `upload_ssh_host_key_scp` (`Switch.UploadSSHHostKeySCP`, `gngsw
upload-ssh-host-key-scp`), which has the switch fetch a host key of one's own from an SCP
server. To have the same, Python would need:

- to check a local copy of the key first: RSA, 2048 to 4096 bits, PEM of the kind PKCS#1, no
  passphrase; and to show its fingerprint, never the key. The MCP tool takes the public key only;
- to refuse it over SSH, and without force if there is an RSA key or that is not known, if SSH
  is on, if host keys are pinned without the new one, and on a stack;
- to turn SSH off for the copy and on again, also after a refusal or Ctrl-C, but to leave it off if
  the outcome of the copy is not known;
- a copy dialogue that does not take "Host key file transfer operation completed
  successfully" for the question about the SCP server's key. Python answers "yes" to every
  "host key", in the copy of a certificate too, and twice if "continue connecting" and
  "(yes/no" come in separate reads. Go answers once, and "host key" counts only in a line
  that ends in "?" or ":", without a line break, after which nothing comes for a second;
- to say "not copied" only after known words of failure, to quote a question that it left open,
  with the SCP password hidden, and to say "nothing was changed" only if SSH was seen to be on again;
- to compare the key that the switch then presents, or, if the host has a port and that of SSH
  is not given, or only a console is given, to warn that whether the switch uses it is not
  known, and to say so before asking the user.

Neither library can log in with a key or store a user's key on a switch. No supported
switch is known to accept one.

## The switch's own HTTPS certificate (December 2026)

Go has `get_https_certificate_status`, `generate_https_certificate` and
`delete_https_certificate` (`Switch.GetHTTPSCertificateStatus` and so on, `gngsw
https-certificate-status`) for the GSM7252PS and both M4300s, over SSH, telnet and the
console. Python only uploads certificates. The evidence is CERT-1 in
[hardware-findings.md](hardware-findings.md): manuals, and no run on a switch. To have the
same, Python would need:

- two lines of `show ip http`, where a missing line or an unknown word is "not known", with
  a warning, and never "no";
- to refuse to generate one without force if there is one or that is not known, if HTTPS is
  on, if a certificate is pinned, and on a stack;
- to refuse to delete it without force, and with force too if it is not known whether there
  is one;
- to send the command once, wait with a limit, and then say that the outcome is not known;
  also if one was there before and the switch was not seen at work, since then nothing shows
  that the certificate is a new one, and likewise if its answer looks like a refusal;
- to refuse to turn HTTPS on while the switch generates a certificate;
- to say that a certificate of one's own is better.

## The web UI over HTTPS on request (December 2026)

Go can use the web UI of the GSM7252PS, S3300 and M4300-24X over HTTPS: `WithHTTPS`, `gngsw
--https`, `NGSW_HTTPS`, `https.use` in the inventory. In Python each model has one fixed scheme,
HTTPS on the M4300-16X only, as in Go without these. It IGNORES `https.use`: with the same
inventory it sends the password over plain HTTP and says nothing.

On these three models Go does not follow a redirect from HTTP to HTTPS on the same host, since
that would be HTTPS that nobody asked for, without a check of the certificate. It is an error
that says so. On the GS728TPP and the Plus models, where HTTPS cannot be asked for, Go follows it.

## Pinning the SSH host key and the HTTPS certificate (December 2026)

In Go the inventory can say what to expect, as `ssh.host_key_sha256` and
`https.certificate_sha256`, one SHA-256 fingerprint or a list, and so can the options
`WithSSHHostKey` and `WithHTTPSCertificate`. Any other key or certificate is then an
error of its own kind, before a user name or password is sent.

`gngsw` has `--ssh-host-key-sha256` and `--https-certificate-sha256` for a switch given
with `--host`. It warns if something is pinned but the password goes over a connection
that checks nothing, and notes if a pin given as a flag is not checked, as over SNMP, the
default. `gngsw-mcp` says neither in its results. `ssh-host-key` and `https-certificate`
print the lines for the inventory if nothing is pinned yet.

Python has none of this. It IGNORES the two tables, as it does every unknown key: with
the same inventory it connects to whatever answers and sends the password, and says
nothing. It also accepts what Go refuses when it loads the file: a pin for a model where
it could never be checked, an empty list, an MD5 fingerprint, an unknown key in the tables
`ssh` and `https`, and what looks like a pin elsewhere in the file by its
name or value, such as `https.certificate_sha256` below the header
`[switches.NAME.http]`, or a fingerprint called `tls.pin`.

To have the same, Python would need to compare the key between `start_client` and
`auth_password` of its paramiko transport, and the certificate in the TLS handshake, not
in a connection of its own beforehand, since the next one could reach something else.

No pin was ever checked against a real switch.

## Passwords on the command line (December 2026)

Other users of a computer may be able to see the arguments of a running program. For
each of `--community`, `--write-community` and `--http-password`, `gngsw` has a form that takes
a file (`--community-file`, `--write-community-file`, `--http-password-file`), and it
warns when the secret itself is given, or is in `--scp-source`. The read community
"public" gives no warning. `ngsw` has neither. To have the same, Python would need:

- the three flags, each refused together with the one it replaces, and "-" for one line
  of standard input, for `--scp-password-file` too. Only one flag can have "-";
- one rule for these files: one line, without its line break. Python removes all white
  space around the SCP password, so one that starts or ends with a space is changed
  without a word. Go keeps the space and warns. It sends bytes that are not UTF-8 as they
  are, and refuses a second line, a byte order mark and more than 4096 bytes;
- a warning if the permissions let other users use the file, also one on standard input
  (Go does not check on Windows);
- a notice at a terminal of what to type, and one if a file or pipe takes longer than a
  second;
- errors that do not repeat the file name, which can be the password itself by mistake.

A file that holds a secret may be used by its owner alone, or it is refused
(`EnsureSecureFile`). On Windows every mode looks open to others, so Python refuses every
inventory there with a password or write community written out; Go does not check there.
To have the same, Python would need to leave out the check if `os.name` is "nt".

`gngsw capture` leaves values that can hold secrets out of its walk and notes how many
that were. By published copies of NETGEAR's MIBs these are, below the vendor's base,
`.1.2.6` (SNMP communities and trap receivers), `.1.2.9.1` and `.1.2.9.2` (file
transfers), `.1.2.1.3` and `.1.2.1.7` (login accounts, IAS users), `.1.2.28` (RADIUS
dynamic authorization) and `.14.1.6.9` (mail servers), and in the standard MIBs the trap
communities of RMON. Below the vendor's base only the groups 1, 14, 15 and 43 are kept,
and the others are named in a note: those of RADIUS (8) and TACACS (18) hold keys, and not
all of them were read. Its file is readable by its owner alone, also one that was there
before, and it warns that there may be other secrets in it. `ngsw capture` does none of
this. Go also runs `snmpbulkwalk` with `-On`, so its OIDs are always numbers; a walk
without numbers counts as failed. The JSON has the same shape. Whether a switch answers
for the values left out was not looked at.

Go shows what is typed when it asks for the read community; Python does not.

In both MCP servers tools take `community`, `http_password`, `scp_password` and `key_pem`
as arguments. To drop them, every switch must come from the inventory, with a way to
name there the SCP password and the files of a certificate to upload.

## Checking uploaded certificates (December 2026)

Python uploads whatever it is given and takes the switch's word for the result. Go:

- checks the files first: that they can be read, belong together, are valid now by the
  computer's clock and have an RSA key of at least 2048 bits, and on the GS728TPP that
  the key is RSA at all. The 2048 bits are Go's rule, not a known limit of the switches.
  Nothing overrides these checks, force neither. It warns if the certificate does not
  name the switch;
- sends the certificate and the key once each if a file holds both, where Python sends
  the files as they are. So certificates that are only in the key's file are not sent;
  Go warns about them. If a damaged private key is left in the certificate's file, Go
  refuses, where Python sends it as part of the certificate;
- refuses to install a certificate by SCP that is not a pinned one, where one is pinned;
- looks at what the switch presents also if the reply to the upload was lost or not
  recognised, and adds that to the error;
- needs force for `upload_certificate_scp` too, which Python does not;
- compares what the HTTPS server then presents with the new certificate, for up to
  15 s, a time that is assumed. If it is another one, or could not be read, the upload
  is an error. For SCP it can compare only if it is given a copy of the certificate
  (`cert_pem`, `--cert`); without one it checks that the certificate changed.

Python's fake has no HTTPS server, so an upload over the web UI of it ends in Go as
"could not be read".

## PoE configuration and power budget (December 2026)

Compared with Python PRs #39 and #44, both in Python main (`23af0e1`). The tests
compare both reads through the libraries, the CLIs and the MCP servers.

1. **A power or limit that is not a number is an error.** Python reports None for
   such a cell in the command-line port table and in the GS728TPP's page.
   On a port with PoE off, Go gives nil as well: no capture shows what a switch
   prints there.
2. **A PoE write reads only the state of its own port**: whether PoE is on, and
   what the port is doing. Python reads and checks the whole table, with the
   power, so a value it does not understand, or a port the switch leaves out,
   fails the write or its verification. Over SNMP neither reads the
   configuration for a write, but Python reads the power of every port.
   Over the command line, a status that Go does not know does not confirm that
   PoE was turned on (`fastpath/writer.go` SetPoE); Python takes it for on.
3. **The fake has one budget** (`virtual.State.PoeBudget`), shown over every
   protocol. Python's keeps one for SNMP and one for the web UI and command line,
   each with the numbers of its own capture, so three consumed powers differ:
   the GSM7252PS over SNMP, and the S3300 over SNMP and the web UI
   (`_KNOWN_POE_CONSUMED_DIVERGENCE` in `crosstest/python/cc3_read_diff.py`, and
   `powerInUse` in `test/crosslang/known.go` for the reads after a write).

4. **Three more priorities over SNMP.** On the FASTPATH switches Go reads the codes
   1, 2 and 3 as critical, high and medium, as Netgear's PoE MIB for the M4300 says.
   Python gives the numbers. Neither names 1 or 2 on the GS728TPP.
5. **`set_poe_config` is only in Go** (`docs/hardware-findings.md`, POE-2). For the
   same function Python needs: `set_poe_config(port, *, priority, power_mode,
   limit_type, power_limit_mw, detection_type, force, backend)` over SNMP, the web UI and
   the command line, a CLI command
   `set-poe-config` with `--priority`, `--power-mode`, `--limit-type`, `--limit-mw`
   and `--detection`, an MCP tool with the library's argument names, and the operation
   in its capability table with the same refusals and caveats. Over SNMP more than the priority
   is sent only if the backend is named, and the power mode is refused. Its fake must keep the
   columns that a row of the PoE page carries, which it now ignores, and the priority
   column over SNMP. Its GS305EP page is invented and has to be replaced first.

6. **`get_poe_budget` over the command line of the M4300-16X is only in Go**, from the
   manual's sample. Python refuses it, since no output was saved. The sample's powers have
   no unit, so Go gives None for both and `power_unit_confirmed` false; a Python version
   should too. Meanwhile `onlyGoHas` in `test/crosslang/known.go` leaves it out of the
   comparisons, and `TestWrites` checks that Python still refuses.

## One state behind every protocol of the fake (December 2026)

A real switch has one state, so a change over any protocol shows over the
others at once. In the fake it did not always, and Python's fake, which this one
was ported from, still has these faults. `facade_one_state_test.go` checks it for
every model, protocol and operation in the capability table, and with `-v` lists
what it cannot check. SNMP shows every change in both.

1. **A port has one switchport mode** (`State.switchportMode`). Python has one
   for the CLI, one for SNMP and a list of ports that the web page refuses. So
   the Go fake's M4300-16X web page refuses ports 9 to 16, which are trunks, and
   Python's accepts them. The CLI's `vlan participation`, `vlan tagging` and
   `vlan pvid` do nothing on a trunk port here; in Python they take effect. Both
   are assumptions: the refusal and the ignored commands were measured in access
   mode only. It is also assumed that `switchport mode access` or `trunk` over
   the CLI of the S3300 changes no membership, and that its web page still
   accepts such a port.
2. **A membership change on an M4300 reaches the general-mode lists** also from
   the CLI and the web page. In Python the next SNMP write to the port undoes it.
3. **A port that is configured in a VLAN but not taking part** (`ConfiguredOnly`)
   can be removed over SNMP and the CLI too. On the GSM7252PS these are 1/0/50
   and 1/0/51: they are in a LAG ("PC Mbr" in `gsm7252ps_show_port_all.txt`), and
   `gsm7252ps_show_vlan_90.txt` has both as Exclude now and Include configured,
   and `gsm7252ps_vlanStatus.html` shows them in none of its 14 VLANs. Python's
   seed has them so in VLAN 1 only, and as members of ten others, which is wrong
   (`_KNOWN_LAG_MEMBER_DIVERGENCE` in `crosstest/python/cc3_read_diff.py`). A web
   page apply leaves such a port alone unless its own cell
   changed; Python's makes it a member whenever any port is written. Go is
   probably right, but that is inferred: nobody has captured an apply on that
   page.
4. **Deleting a VLAN returns the ports that used it to VLAN 1** over every
   protocol. That a real switch does so is an assumption. The PVIDs of all other
   ports stay, also where SNMP set one that is not the access or native VLAN;
   what a real M4300 does with such a PVID is unknown.
5. **A VLAN made on the GSM7252PS's web page** gets the untagged bit of all 52
   ports and 64 LAGs, and no member, as measured, on both fakes. What SNMP and the
   command line leave there was not looked at, so neither fake sets the bits then.
6. **A new VLAN on an M4300 has the trunk ports that allow it** at once
   (`State.createVlan`). In Python each joins at the next write to that port. The
   measured rule is that a trunk carries the allowed VLANs that exist; that it
   joins at the moment of creation is an assumption.
7. **The M4300-16X accepts writes of the Q-BRIDGE egress list**, as the real one
   did with no port in access mode. Python's refuses them all, because it counts
   the CPU, LAG and VLAN interfaces as access ports.

Some protocols of a real switch do disagree, and the fake keeps that: the
configured and current members of VLAN 1 on the GSM7252PS, the sensors of its
web page, and the CLI's PoE status, which lags behind by one read.

Two faults that the test found were in both libraries. Go has fixed them, see "Port
status".

## SNMP access (December 2026)

Go has `get_snmp_access`, `add_snmp_community`, `change_snmp_community` and
`remove_snmp_community` over SNMP, for the GSM7252PS, S3300 and both M4300s, and on the
command line of the same without the S3300. Python has
nothing for it. They follow the text of NETGEAR's MIB and manuals, and neither library has used
them on a switch, see SNMP-1 in [hardware-findings.md](hardware-findings.md). To have
the same, Python would need:

- names of communities that show nowhere unless asked for: not in tables, JSON, MCP
  answers, `repr`, errors or logs;
- a check that the community at a position is still the expected one, since positions move;
- a name for a write from a file or standard input only, and no MCP tool that adds a
  community or shows a name;
- the order out of service, settings, read back, on, and an error that says what is left
  behind if a step fails;
- to read the list back again when an answer is lost, and then an error that says what may
  be out of service, how to finish the change, and not to save before that;
- to refuse, without force, what could end the access over SNMP, and with force too a
  change of the community that the write itself uses, or any change if it is not known
  which one that is;
- over MCP, to ask for force before a community becomes read-write or open to every
  address, or more addresses can use a read-write one;
- on the command line, errors that repeat neither the command nor the answer, a check of the
  characters and words that a name may have there, and warnings that the switch may log the
  command and that telnet does not encrypt it;
- `get_event_log` to hide the passwords, keys and names of communities in logged commands, as Go
  does, from the same list as a recording: `internal/cmdsecret` has the commands, and says which
  are in which of NETGEAR's manuals. The switch's own log and its syslog servers still have them;
- `ngsw capture` to leave out the communities and passwords, as described above for
  `gngsw capture`.

## The IPv6 management address (January 2027)

Go has `get_ipv6_config`; Python has a wish (its issue #28) and a plan (its #29), whose names Go
uses, `ip6` on the command line included. Go also sets it, on the GSM7252PS and GS728TPP, with
`set_ipv6_address`, `delete_ipv6_address` and `set_ipv6_gateway` from the plan, and `set_ipv6_enabled`
and `delete_ipv6_gateway`, which the plan does not have (all in `pendingWrites`). When Python gets it, the two should agree on:

- a list of gateways, since a GSM7252PS shows two. The plan has one;
- `origin`: null where the switch does not say it. The plan has the words `static` and
  `link-layer`, but nothing captured shows how a switch marks an address that somebody
  configured. `origin_text` has the switch's own word;
- null for DHCPv6 and autoconfiguration where they are not shown;
- multicast groups left out, which the plan lists;
- no field in `snapshot`. The plan has one;
- `force` only for what the call's own connection needs. The plan asks for it always. Where
  the connection is not known, Go warns, and to turn IPv6 off over an IPv6 address that the switch does
  not list, it asks for `force`;
- a change that is there already: Go sends nothing and says so;
- no `eui64`, which the plan offers: the switch then makes an address that the library cannot
  compare with what was asked;
- the M4300s, which the plan includes: Go refuses them, since `ipv6 management` deletes the interface
  that was there (IPV6-1 in `docs/hardware-findings.md`).

## Whether NSDP is on (January 2027)

Neither library can read or change it; Python's
[issue #25](https://github.com/mithro/python-netgear-switch-library/issues/25) asks for it. Go has the service name
`nsdp`, whose error says where the web UI has the setting. So does Go's error when a switch that has not
answered before stays silent over NSDP; Python's says only that the request timed out. See NSDP-1 in `docs/hardware-findings.md`.
