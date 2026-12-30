# Recording a switch

`gngsw record DIRECTORY` records what this repository has never seen of a switch. It only
reads. **It has only been run against the simulated switches.** Nobody should run it on a
real one without the owner's yes.

## How to do it

1. See what would be sent. This contacts nothing and needs no password:

       gngsw --config switches.toml --switch NAME record out --dry-run

2. Close other sessions on the switch, then record:

       gngsw --config switches.toml --switch NAME record recordings/NAME

   It says what it will do and asks.
3. Read **all** of the files before you give them to anybody, `SUMMARY.txt` first.
   `--hide-names` also replaces the names that it recognises.

| Switch | Command | Pauses | What it gives |
|---|---|---|---|
| GSM7252PS | `record DIR` | 1 min | SNMP, web pages, SSH session |
| M4300-24X, M4300-16X | `record DIR` | 1 min | the same |
| S3300 (gsm7228ps) | `record DIR`, then `--backend telnet record DIR2` | 1 min | SNMP, web pages; the session needs telnet, which sends the password unencrypted |
| GS728TPP | `record DIR` | 15 s | SNMP, web pages |
| GS110EMX, GS305EP, GS105PE | `record DIR` | 10 s | NSDP, web pages |
| M7300, XS748T | `record DIR` | 15 s | SNMP; nothing of these two was ever seen |

SNMP takes one request for each row, with a pause of 20 ms. On a switch with 52 ports that
is some thousand rows, so expect several minutes. This is an estimate: nobody has measured
it. The program stops after 30 minutes. `--port N` chooses the port for the commands about
one port; choose one with a neighbour, and on a PoE switch one that supplies power.

## What it answers

The names are the sections of [hardware-findings.md](hardware-findings.md).

- **The command line in general:** the login, the prompt, whether and how the switch
  repeats a command, one of more than 80 characters too, the line ends, the pager, and
  what `exit` does. No raw session was ever recorded, and the library's reading of
  answers rests on assumptions about all of these.
- **SERVICES-1, PRESENTED-1, CERT-1:** the state of HTTP, HTTPS, SSH and telnet, the
  web pages about them, the certificate and the SSH host key.
- **PORT-1, PORT-2, STATS-1:** port state, speed, duplex and counters over each interface.
- **TRUNK-1:** the configuration of one port.
- **LLDP-1:** neighbours over SNMP, with all columns, and one in detail.
- **POE-1, POE-2:** the PoE tables and the port configuration.
- **SAVE-1:** what the switch says about saving, read only.
- **WEB-1, VLAN-1, VLAN-2:** the pages for ports and VLANs, and some addresses that are
  known from other models only.

It does not answer anything that needs a change, such as what a switch says to a wrong
value, or whether a saved configuration survives a restart.

## What it may send

- Over SSH or telnet: `enable`, its password, `terminal length 0`, `exit`, a space at
  the pager, and commands that begin with `show`. Never a `?`.
- Over HTTP: one login, one GET for each page in the list, and the logout.
- Over SNMP: GET and GETNEXT. Over NSDP: one read.

A guard at each connection checks this again and refuses anything else, whatever the list
says. There is one connection at a time, one second between two requests, and at most one
login for each interface. A refused connection or login ends that interface only. After a
time-out, an unknown question or anything else unexpected, nothing more is sent at all.
What was read until then is written.

`show` commands only show something according to NETGEAR's manuals. That a GET of these
pages changes nothing is known for the captured ones and assumed for those marked as
guessed.

## What is taken out

The passwords, communities and web sessions that the program knows are replaced in every
usual spelling, and so is what looks like a password, community, private key or hash. If
one of the known ones were still there, nothing would be written. MAC and IP addresses and
serial numbers stay.

**The gap:** a secret that the program does not know, in a place where it does not expect
one, stays in. That is why somebody has to read the files. Only the owner can read them on
the disk (not on Windows, where that is up to the directory), and `SUMMARY.txt` says what
was replaced and which names were found.
