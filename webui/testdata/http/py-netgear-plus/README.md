# Pages of a GS308EP and a GS105PE

These are pages of two real switches, saved by the
py-netgear-plus project (<https://github.com/foxey/py-netgear-plus>, `pages/`, commit
`c52888f`), under the Apache License 2.0, which is in `LICENSE` here. That project has
no NOTICE file. This library does not support the GS308EP, a sister of the GS305EP.

Changed here: the session hash is zeros, and every port name is "a name".

The pages of the GS308EP are from firmware V1.0.1.4.

- `gs308ep_getPoePortStatus.html`, `gs308ep_PoEPortConfig.html`: the PoE pages. Port 7
  is off, and the switch could not read its settings ("Get Value Fault").
- `gs308ep_unauthenticated.html`: what it sends when nobody is logged in. It may
  have been indented by hand.
- `gs105pe_status.html`: a GS105PE with firmware V1.6.0.17. Unlike the page that we
  saved ourselves, from V1.6.0.4, it has a column with the port's description.
