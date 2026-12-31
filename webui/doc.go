// Package webui reads and configures NETGEAR switches through their own web
// interface. It logs in the way a browser does, fetches the pages, parses them
// into the types of package model, and posts the forms the pages would post.
//
// Most programs should use the root package netgearswitch, which picks a
// backend, resolves the password and adds the port for them. Use this package
// directly to control the session, to read something the root package does
// not expose, or to parse a page saved earlier.
//
// # Getting started
//
// A [Session] carries the login, a [Reader] reads and a [Writer] writes.
// [HTTPClient] is the Session that talks to a real switch.
//
//	m, err := model.GetModel("gs305ep")
//	if err != nil {
//		return err
//	}
//	spec, err := webui.HTTPSpec(m)
//	if err != nil {
//		return err
//	}
//	client := webui.NewHTTPClient("192.0.2.10", password, spec)
//	defer client.Close()
//	reader, err := webui.NewReader(client, m)
//	if err != nil {
//		return err
//	}
//	statuses, err := reader.GetPoE(ctx)
//
// Nothing is sent until the first read or write, which logs in by itself.
//
// On a gsm7228ps (S3300) each login makes the switch save its running configuration, so
// even a read makes unsaved changes permanent. See [HTTPModelSpec].LoginSavesConfig.
//
// # Which models, and what they can do
//
// [HTTPSpecs] holds one [HTTPModelSpec] for each of the eight supported models.
// An empty path in it means that no page for that operation is known, and the
// operation is refused with an error wrapping [model.ErrUnsupportedCapability].
//
//	model      login scheme     page dialect  reads beyond ports, VLANs and PVIDs
//	gs305ep    MergeHashCGI     Standard      counters, PoE
//	gs105pe    MergeHashCGI     GS105PE       counters, management IP, host name
//	gs110emx   Gambit           GS110EMX      counters, management IP, host name
//	gsm7228ps  CheetahForm      S3300         counters, PoE and its power budget, LLDP, MACs, management IP, syslog
//	gsm7252ps  CheetahForm      XEFastpath    as gsm7228ps, and sensors, users, services
//	m4300-24x  CheetahV1        M4300         as gsm7252ps, without PoE (it has none)
//	m4300-16x  CheetahV1        M4300         as gsm7252ps, without the PoE power budget
//	gs728tpp   XMLAPI           GoAheadXML    PoE, LLDP, MACs, sensors, management IP, host name
//
// The m4300-16x, gs728tpp and gs305ep have PoE, but no page with the power
// budget has been saved from them, so [Reader.GetPoEBudget] refuses them.
//
// No model serves the switch's event log here. Package capabilities answers the
// same question in code, for writes too.
//
// This package was never used on a gs305ep. Its PoE and login pages are another
// project's captures of a real GS305EP, see testdata/http/ntgrrc. The port status,
// counter and VLAN pages are those of its sister GS308EP, see
// testdata/http/py-netgear-plus.
//
// # Why PoE on a Plus switch needs HTTP
//
// NSDP, the usual protocol for the Plus family, has no PoE field at all, and
// Plus switches have no SNMP agent. On the gs305ep the web interface is
// therefore the only way to read PoE status, switch PoE on or off, or
// power-cycle a port. The gs110emx has no PoE. The gs105pe passes PoE through,
// but has no page to read or control it.
//
// # Login: LoginSchemeMergeHashCGI (gs305ep, gs105pe)
//
// The login page carries a random value. The client posts the MD5 of the
// password interleaved with that value (see [Merge] and [MergeHashMD5]), and
// the switch answers with a cookie named SID. The value changes, so every login
// starts by fetching the form. Pages that write also carry a CSRF token, an
// input named "hash", which has to be sent back ([ParseCSRFHash]).
//
// # Login: LoginSchemeGambit (gs110emx)
//
// The password hash is the same, but there is no cookie. The switch returns a
// token named Gambit, and the client adds it to every later request: in the
// query of a GET, in the body of a POST. The switch has few session slots and
// refuses new logins once about five are open, so closing the client matters
// most on this model. See Useless logins below for how the client avoids using
// them up.
//
// # Login: LoginSchemeCheetahForm (gsm7228ps, gsm7252ps)
//
// The user name "admin" and the password are posted as an ordinary form,
// unhashed, and the switch answers with a cookie named SID. Over plain HTTP the
// password is readable on the network.
//
// # Login: LoginSchemeCheetahV1 (m4300-24x, m4300-16x)
//
// This is also an unhashed user name and password, posted under /v1, with a
// cookie named SID (SIDSSL on the m4300-16x). The switch answers 403 to a
// request without a Referer header, and the m4300-16x also wants Origin on a
// POST; the client sends both on every request. Some firmware adds a CSRFToken
// to each form, which the client and the form builders send back.
//
// # Login: LoginSchemeXMLAPI (gs728tpp)
//
// The interface is an XML API. GET / redirects to a path that contains the
// session's own segment, and a second GET under that path carries the user name
// and password in its query string. The switch returns a session ID in a
// response header, which the client turns into a cookie. Over plain HTTP the
// password is readable on the network, and it can appear in the logs of a
// proxy.
//
// # Page dialects
//
// The login scheme does not decide the page format, so [HTMLDialect] is
// separate. The gs105pe logs in exactly like the gs305ep and serves different
// pages. The parsers are named after their dialect:
//
//   - ParsePortStatus and the other unprefixed names: gs305ep.
//   - ParseGS105PE, [ParseVLANIDs], [ParseMembership] and [ParseSelectedVlan]:
//     gs105pe.
//   - ParseGS110EMX, [ParseInterfaceStats] and [ParseSysInfo]: gs110emx.
//   - ParseXE: gsm7252ps, and gsm7228ps where ParseS3300 has no version of its
//     own. [ParseXEPoE] and [ParseXELLDP] serve the M4300 as well.
//   - ParseM4300: both M4300 models.
//   - ParseXUI and ParseFastpath: pages that all four managed models share,
//     including the forms used for writing.
//   - ParseGoAhead: gs728tpp.
//
// Parsers do no I/O. A parser that returns an error returns one wrapping
// [model.ErrHTTPUnexpectedPage] when the page is not the one it expects,
// instead of an empty result.
//
// # HTTPS, ports and certificates
//
// Every model is reached over plain HTTP on port 80 except the m4300-16x, which
// uses HTTPS on port 49152. [HTTPModelSpec].Secure selects the scheme. The port
// is not added automatically: pass "host:49152" to [NewHTTPClient] for that
// model. The root package does this itself.
//
// [HTTPModelSpec.OverHTTPS] is for the gsm7252ps, gsm7228ps and m4300-24x over HTTPS, on
// port 443. Nobody has tried that on a real one. For the first two the client then accepts
// TLS 1.0 and its ciphers, but not RC4; the settings are named in full, so neither the
// version of Go nor GODEBUG changes them. The other clients keep Go's defaults, which
// refuse a switch that has only TLS 1.1 or only RSA key exchange.
//
// On these three a redirect from HTTP to HTTPS is an error, which says that HTTPS has to be
// asked for. On the gs728tpp and the Plus models, where it cannot be, one on the same host
// is followed, except where no redirect is. That is HTTPS without a check of the
// certificate. None from HTTPS to HTTP is followed.
//
// The certificate of the switch is not checked by default, because these
// switches ship with self-signed ones. An HTTPS connection is then encrypted
// but the client cannot tell the switch from an impostor. Use
// [WithCertificateSHA256] to name the certificate to expect, or [WithVerifyTLS] once the
// switch has one that the system trusts. The root package's
// Switch.GetHTTPSCertificate shows the certificate without logging in. Proxy
// environment variables are ignored.
//
// # Sessions, logout and Close
//
// Call [HTTPClient.Close] when finished. It logs out on the models with a known
// logout page: gs305ep, gs105pe and gs110emx. No logout page is known for the
// four managed models and the gs728tpp, so there Close sends nothing and the
// session stays open until the switch drops it. On every model a closed client
// refuses further requests; make a new one instead.
//
// When a session is lost:
//
//   - gs728tpp: a read logs in again and is repeated once. A write is not
//     repeated; it returns an error wrapping [model.ErrHTTPAuth].
//     The next read logs in again, but another write does not.
//   - Other models: the request returns an error wrapping [model.ErrHTTPAuth],
//     and the next request logs in again. On the gs110emx a write was then not
//     applied. On the others that is not known.
//
// What a switch answers to a request whose session has ended was measured only on
// the gs110emx and gs728tpp. On the others the client looks for the fields of the
// login page, and on the gs305ep and gs105pe also for a page that only opens
// /login.cgi, which a GS308EP was seen to send.
//
// # Useless logins
//
// If the switch accepts a login but answers the first request after it as if
// nobody had logged in, and does so three times in a row, the client stops logging
// in for a minute, so as not to use up the switch's sessions. Requests then fail
// with an error wrapping [model.ErrHTTPAuth] that gives the time left. After that
// the client tries once a minute. A request that works, or a call to
// [HTTPClient.Login], ends this. Putting PoE back after a failed power cycle is
// exempt from it.
//
// # Limits and retries
//
// Each request has a limit of 15 seconds. It is 60 seconds for one to the page that
// creates and deletes the VLANs of a gsm7252ps, and for the write to that page of a
// gs110emx. A GET whose connection is dropped is tried up to three times in all. A POST
// is never repeated, because a dropped connection does not show whether the switch
// applied it. For the same reason a POST does not follow a redirect: it is an error that
// says so, and wraps [model.ErrHTTPAuth] if the redirect leads to the login page. Only
// the login follows a 301, 302 or 303, with a GET and on the same host, port and scheme,
// or from HTTP to HTTPS as said above. The password is sent once. A read follows a
// redirect within the same limits only. If one leads to the login page elsewhere, the
// session is gone, and the next call logs in again.
//
// # Writes
//
// A Writer reads the setting back after changing it and returns a
// [*model.WriteVerificationError] if the switch does not show the new value.
// Exceptions are documented on the methods. The managed models answer HTTP 200
// even when they refuse a write; the refusal is in the page, and is returned as
// an error wrapping [model.ErrHTTP] with the switch's own message.
//
// If a change was sent but cannot be read back, the error says whether the switch
// accepted it, and then wraps [model.ErrNotReadBack]. An accepted change has probably been
// made. In both cases read the
// setting again before repeating the write.
//
// A VLAN ID outside 1 to 4094 gives an error wrapping [model.ErrHTTP], and
// nothing is sent. So does creating VLAN 4094 on a gsm7252ps or
// gsm7228ps.
//
// Pages are checked before they are used for a write. A port that is not on the
// page gives an error wrapping [model.ErrConfig], and a page for another VLAN, or
// with a state this package does not know, one wrapping
// [model.ErrHTTPUnexpectedPage]. Nothing is changed in these cases.
//
// [Writer.SetPVID] is not supported on the m4300-16x, because the request that its page
// sends has not been captured. On the gsm7228ps and m4300-24x it was never run on a real
// switch, and this package does not hold it back; see [PVIDWriteUnverified].
//
// [Writer.CreateVlan] and [Writer.DeleteVlan] are not supported on the two M4300s, for the
// same reason. On the gsm7228ps and gs110emx they were never run on a real switch, and
// this package does not hold them back; see [VLANWriteUnverified].
//
// # Errors
//
//   - [model.ErrUnsupportedCapability]: this model's web interface, or this
//     package, cannot do the operation.
//   - [model.ErrKnownUnimplemented]: the switch can do it, but by another
//     protocol. Only [Writer.UploadCertificate] returns it.
//   - [model.ErrProtectedPort]: a protected port, or a disruptive operation,
//     without force.
//   - [model.ErrHTTPAuth]: login refused or session lost.
//   - [model.ErrHTTPUnexpectedPage]: the page was not the expected one.
//   - [model.ErrConfig]: the host is not usable, or the switch's page does not
//     list the port.
//   - [model.ErrHTTP]: any other HTTP or transport failure. [model.ErrHTTPAuth]
//     and [model.ErrHTTPUnexpectedPage] match it too.
//
// # Concurrency
//
// The switch itself remembers which VLAN a session last selected, so reading or
// writing VLAN membership from two goroutines over one session can mix up their
// pages. Use one HTTPClient per switch and one operation at a time.
package webui
