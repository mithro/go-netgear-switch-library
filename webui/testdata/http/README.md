# Captured HTTP web-UI fixtures

Byte copies of `tests/fixtures/http/*` from the pinned Python reference
`python-netgear-switch-library` @ `1841111` (snapshot worktree
`go-port-pin-1841111`), copied 2026-07-31. Real captured switch web-UI pages
(HTML) and GoAhead XML responses. Used to verify the webui dialect parsers
byte-faithfully and to drive the virtual HTTP face's renderers. Do not edit —
regenerate by re-copying from the (re-pinned) reference.

Twelve more files were copied 2026-08-17 from the same reference @ `b26eb1f`
(worktree `go-port-pin-b26eb1f`), for the GetUsers/GetServices slice:
`{gsm7252ps,m4300_24x}_user_management.html`, `gsm7252ps_user_configuration.html`
(the SNMPv3 trap page `ParseXUIUsers` must NOT mistake for login accounts), and
`{gsm7252ps,m4300_24x}_{http,https,ssh}_configuration.html` +
`{gsm7252ps,m4300_24x}_telnet.html` (the four management-service pages), plus
`gsm7228ps_http_configuration.html` (the S3300 page with no admin control at
all, for `ParseServicePage`'s refusal path).

Four more were copied from the same `b26eb1f` reference, for the GetSyslog
slice: `{gsm7252ps,gsm7228ps,m4300_24x,m4300_16x}_syslog_configuration.html` --
`syslogConfiguration.html` on all four managed models, used to verify
`ParseXUISyslog` against real captures rather than only the virtual mock's
own renderer.

Four more are from Python PRs #39 and #44. They were read on 30 December 2026:
`{gsm7252ps,gsm7228ps}_poeConfiguration.html`, the PoE power budget, and
`{gsm7252ps,gsm7228ps}_xe_poeInterfaceConfiguration.js`, the script that holds
the labels of the PoE page (`/scripts/_xe_poeInterfaceConfiguration.js`).

Two are from Python PR #48 (917750d), read on 31 December 2026:
`fastpath_pvid_submitted_forms.json`, what the APPLY of three captured PVID pages sends in
a browser, and `gsm7252ps_pvid_apply_replies.json`, four requests to a real GSM7252PS with
what its answers said. The answers themselves are pages of the switch and are not kept.

Two are from Python's branch `s3300-http-vlan`, commit 0222c93, which is not in its main
branch. `gsm7228ps_vlan_configuration_live.html` is the S3300's page for creating and deleting
VLANs, read from 10.1.5.11 (firmware 6.6.4.26) on 30 December 2026.
`gsm7228ps_vlan_submitted_forms.json` has what that page sent in a browser on the same day,
with a local web server in place of the switch. No form was sent to a switch.

`gs728tpp_ipv6.xml` is not a byte copy. It is the answer quoted in Python's issue #28 (firmware
6.0.1.30), which has a comment in place of the multicast rows. The frame
around it and the `IPv4InterfaceList`, which the library asks for too, were added from
`gs728tpp_mgmt_ip.xml`.
