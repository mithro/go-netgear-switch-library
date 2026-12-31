# Parity with Python, then full control over every interface

Goal, as set on 30 December 2026: monitor and control everything over every
interface, develop it against accurate emulators, keep the Go and Python
libraries functionally identical, document both, and verify on real hardware.

Baseline: Go `ce90e06`, Python `8128311`.

## 1. Bring Go level with Python main

- [x] `PortStatus.OperStatus`
- [x] `GetEventLog`: library, fake switch, CLI `events`, MCP tool
- [x] MCP streamable HTTP transport; `identify` by inventory name
- [x] Support table regenerated from Python main (825 entries, all equal)
- [x] Cross-language suites runnable from a clean checkout, and a CI job
- [x] GS110EMX over HTTP: VLAN read and write (Python #17), PVID (Python #19)
- [x] HTTP logout on close (Python #18)
- [x] `save_config` (Python #35, still open there: `capabilities/pending_test.go`
      lists it until the pinned Python has it)
- [x] HTML entities in GS110EMX port names (Python #23)
- [x] What Python main had gained since (`d4e885d`): VLAN create and delete on the
      GSM7252PS over HTTP (#41), matching NSDP replies to requests (#46), and
      careful reboots and console logins (#18, #38)
- [x] VLAN: create and delete on the GS110EMX over HTTP (Python `23af0e1`, #42).
      Switched off in both until it has been run on a real switch: VLAN-2 in
      `docs/hardware-findings.md`

- [ ] Python lacks `set_poe_config`, which Go has (see POE-2 in
      `docs/hardware-findings.md`)

## 2. Close the gaps both libraries share

Each needs a captured page, command or OID before it is written, and lands in
both libraries. The support table is the list of what is missing.

- [ ] Port: speed over SNMP, description over HTTP, event log over CLI and HTTP
- [x] PoE, reading: configured mode, priority, limits and class (Python #39), and
      the power budget (Python #44)
- [x] PoE, writing the configuration: Go's `set_poe_config`, over the web and in
      part over SNMP. What is missing needs the recordings of POE-2
- [ ] PoE, reading the rest: the budget of the M4300-16X over its web UI and command
      line, and of the GS728TPP and GS305EP over their web UIs, needs a captured page
      or command output
- [ ] Management interfaces: turn HTTP, HTTPS, SSH, telnet and SNMP on and off.
      Today they can only be read, and SNMP is not listed
- [x] SNMP communities: list, add, change and remove over SNMP, and list SNMPv3 users.
      From the MIB only, see SNMP-1 in `docs/hardware-findings.md`
- [ ] SSH host keys and login keys; changing SNMPv3 users
- [ ] HTTPS certificates on the models that lack upload

## 3. Keep the libraries equal

- [ ] The same CI job in the Python repository, and a nightly run of each
      against the other's main
- [ ] Every write operation, MCP tools and results, and all models' CLI output
      in the cross-language suites
- [ ] Emulators for M7300 and XS748T

## 4. Documentation and hardware

- [ ] Runnable godoc examples for each group of operations
- [ ] A hardware conformance suite. Read-only checks run freely; any write to a
      switch in use needs the owner's agreement, naming the switch and change
