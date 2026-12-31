# Recording a switch

`gngsw record DIRECTORY` records what this repository has never seen of a switch. It sends
nothing that sets anything, but **a web login can make the switch save its configuration**,
see below. **It has only been run against the simulated switches.** Nobody should run it on a
real one without the owner's yes.

## How to do it

1. See what would be sent. This contacts nothing and needs no password:

       gngsw --config switches.toml --switch NAME record out --dry-run

   It also says what is not encrypted, and what stays behind on the switch.
2. Close other sessions on the switch, then record:

       gngsw --config switches.toml --switch NAME record recordings/NAME

   It says what it will do and asks.
3. Read **all** of the files before you give them to anybody, `SUMMARY.txt` first.
   `--hide-names` also replaces the names that it recognises, those in the certificate too.

| Switch | Command | Pauses | What it gives |
|---|---|---|---|
| GSM7252PS, M4300-24X, M4300-16X | `record DIR` | 1 min | SNMP, SSH session |
| S3300 (gsm7228ps) | `record DIR` | 15 s | SNMP |
| GS728TPP, M7300, XS748T | `record DIR` | 15 s | SNMP; nothing of the last two was ever seen |
| GS110EMX, GS305EP, GS105PE | `record DIR` | 1 s | NSDP |

The rest has to be asked for, each time with a new directory. A web login may make the
switch save its configuration, and most of these send the password **unencrypted**:

| Switch | Command | What goes unencrypted |
|---|---|---|
| M4300-16X | `--backend http record DIR` | nothing, this one uses HTTPS. But without a pinned certificate whatever answers gets the password |
| GSM7252PS, M4300-24X, S3300 | `--backend http --https record DIR` | nothing, if the switch has HTTPS on, and the same without a pin; never tried, and wanted for HTTPS-1 |
| GSM7252PS, M4300-24X, S3300, GS728TPP | `--backend http record DIR` | the password |
| GS110EMX, GS305EP, GS105PE | `--backend http record DIR` | a hash of it, from which a weak one can be guessed |
| GSM7252PS, M4300-24X, M4300-16X, S3300 | `--backend telnet record DIR` | the password; only the S3300 needs this, the others have SSH |

| the same four | `--backend console --console DEVICE record DIR` | nothing on a cable; the password with `tcp://HOST:PORT` |

SNMP v2c always sends the community unencrypted.

**The serial console** was never recorded, so such a run is worth much. It gives the login,
the prompts and the logout besides the usual commands. Make sure first that nobody needs the
console, and look at [models.md](models.md#the-serial-console) for one on another machine.

**A web login on the S3300 saves the running configuration.** This was measured on an
S3300-52X with firmware 6.6.4.26 on 2026-12-30, for the Python library: every web login did
it, also one that only read. Changes that nobody has saved become permanent, and a restart
no longer brings the old configuration back. So look for unsaved changes first. Logins over
telnet and reads over SNMP did not save. Whether a web login does this on the other models
is not known, so the web UI is never used without `--backend http`.

**Do not repeat recordings of web pages often.** For the GSM7252PS, S3300, both M4300 and
GS728TPP no logout page is known. Each run leaves a web login open until the switch ends it,
and a switch takes only a few at a time.

SNMP takes one request for each row, with a pause of 20 ms. On a switch with 52 ports that
is some thousand rows, so expect several minutes. This is an estimate: nobody has measured
it. The program stops after 30 minutes. `--port N` chooses the port for the commands about
one port; choose one with a neighbour, and on a PoE switch one that supplies power.

## What it answers

The names are the sections of [hardware-findings.md](hardware-findings.md).

- **The command line in general:** the login, the prompt, whether and how the switch
  repeats a command, one of more than 80 characters too, the line ends, the pager, and
  what `exit` does. No raw session was ever recorded, and the library's reading of
  answers rests on assumptions about all of these. The library says that its terminal is
  500 columns wide. If a long command is drawn again all the same, the switch ignores that.
- **CONSOLE-1:** the login and logout on the serial console, only if that is recorded.
- **SERVICES-1, PRESENTED-1, CERT-1:** the state of HTTP, HTTPS, SSH and telnet, the
  web pages about them, the certificate and the SSH host key. Over the web also the scripts
  of the GSM7252PS, S3300 and M4300s, which decide what a form sends. They are NETGEAR's:
  do not publish them.
- **PORT-1, PORT-2, STATS-1:** port state, speed, duplex and counters over each interface.
- **TRUNK-1:** the configuration of one port.
- **LLDP-1:** neighbours over SNMP, with all columns, and one in detail.
- **POE-1, POE-2:** the PoE tables and the port configuration.
- **IPV6-1:** the management address, IPv6 included. On the GSM7252PS also the web page for it:
  a captured page has a link to it, but the page itself was never captured.
- **NSDP-1:** of a GS105PE the page with the setting for NSDP, at an address known from its
  sisters; of a GS110EMX the scripts that may name that page. Both with `--backend http`.
- **SAVE-1:** what the switch says about saving, read only.
- **WEB-1, VLAN-1, VLAN-2, VLAN-3:** the pages for ports and VLANs, and some addresses that are
  known from other models only.

It does not answer anything that needs a change, such as what a switch says to a wrong
value, or whether a saved configuration survives a restart.

## What it may send

- Over SSH or telnet: `enable`, its password, `terminal length 0`, `exit`, a space at
  the pager, and commands that begin with `show`. Never a `?`.
  If the switch asks about unsaved changes at `exit`, the program hangs up without an
  answer.
- Over a serial console the same, and before that Ctrl-U, Enter, the user name and the
  password. At the end `logout`, and `n` if the switch asks whether to save.
- Over HTTP: one login, one GET for each page or script in the list, and the logout where one is
  known.
- Over SNMP: GET and GETNEXT. A request that gets no answer is sent once more; that is
  the only thing repeated. Over NSDP: one read.
- Before all that: a connection for the HTTPS certificate and one for the SSH host key,
  without a login. If one is pinned and another comes, the run ends there, before any
  password or community is sent. So it does if a pinned one cannot be read. To record all
  the same, take the pin out for that run.
- A redirect after the login is recorded but not followed. How a real switch answers a web
  login was never seen.

A guard at each connection checks this again and refuses anything else, whatever the list
says. There is one connection at a time, one second between two requests, and at most one
login for each interface. A refused connection or login ends that interface only. After a
time-out, an unknown question or anything else unexpected, nothing more is sent at all.
The one exception is an HTTPS port that stays silent when its certificate is not pinned
and nothing in the run needs it. What was read until then is written.

In `nsdp.json` the text of a name has one character for each byte, so a name with letters
such as "ü" can look wrong there. The hex beside it is exact.

`show` commands only show something according to NETGEAR's manuals. That a GET of these
pages changes nothing is known for the captured ones and assumed for those marked as
guessed. The login before them is another matter, see above.

## What is taken out

The passwords, communities and web sessions that the program knows are replaced in every
usual spelling, and so is what looks like a password, community, private key or hash. In a
command that has one, such as `username` or `snmptrap`, the rest of the line goes too, in a
page up to the next tag or the end of the string. A page that shows `password X`, `key X`,
`enable password X`, `user bob password X`, `password encrypted X` or `key encrypted X` keeps
it, since a label can look the same, unless it stands after `CLI:`, with or without a user, as in a log, or
after a prompt such as `(Switch) #` or `(Switch) >`. If one of the known ones were still there, nothing would be written. MAC and IP addresses and
serial numbers stay.

Scripts of the web UI are searched like pages, and there most of what is found is plain code, such
as `var passwordField = "pwd"`. `SUMMARY.txt` counts it as "value in a script". So a script in the
recording can differ from the switch's; `web.jsonl` has the size and SHA-256 of what the switch
sent. They are missing if one of the known passwords or communities was in the script, because
they would help to guess it.

A weak password makes a recording hard to use: if it is `admin`, for example, every "admin"
in it is replaced, the user name too.

**The gap:** a secret that the program does not know, in a place where it does not expect
one, stays in. That is why somebody has to read the files. Only the owner can read them on
the disk (not on Windows, where that is up to the directory), and `SUMMARY.txt` says what
was replaced and which names were found.
