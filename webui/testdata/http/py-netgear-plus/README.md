# Pages of a GS308EP, a GS308EPP and a GS105PE

These are pages of real switches, saved by the py-netgear-plus project
(<https://github.com/foxey/py-netgear-plus>, `pages/`, commit `c52888f`), under the
Apache License 2.0, which is in `LICENSE` here. That project has no NOTICE file.

Changed here, in every file but `gs308ep_unauthenticated.html`: session hashes, the
serial number and the MAC address are zeros, the address is 192.0.2.1, and every
port and VLAN name but "Default" is "a name". The 24-bit numbers with the names of
telephone makers on `gs308ep_vlan.html` are the switch's own list, not addresses.

- `gs308ep_*.html`: a GS308EP with firmware V1.0.1.4. `gs308ep_unauthenticated.html`
  is what it sends when nobody is logged in; it may have been indented by hand. On the
  PoE pages port 7 is off, and the switch could not read its settings ("Get Value
  Fault").
- `gs308epp_dashboard.html`: a GS308EPP with firmware V1.0.1.4.
- `gs105pe_status.html`: a GS105PE with firmware V1.6.0.17. Unlike the page that we
  saved ourselves, from V1.6.0.4, it has a column with the port's description.

This library does not support the GS308EP and GS308EPP. They are sisters of the
GS305EP, of which nobody has published these pages.
