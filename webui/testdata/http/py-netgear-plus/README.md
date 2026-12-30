# Pages of a GS308EP

These are pages of a real GS308EP with firmware V1.0.1.4, saved by the
py-netgear-plus project (<https://github.com/foxey/py-netgear-plus>, `pages/`, commit
`c52888f`), under the Apache License 2.0, which is in `LICENSE` here. That project has
no NOTICE file. This library does not support the GS308EP, a sister of the GS305EP.

Changed here: the session hash is zeros, and every port name is "a name".

- `gs308ep_getPoePortStatus.html`, `gs308ep_PoEPortConfig.html`: the PoE pages. Port 7
  is off, and the switch could not read its settings ("Get Value Fault").
- `gs308ep_unauthenticated.html`: what it sends when nobody is logged in. It may
  have been indented by hand.
