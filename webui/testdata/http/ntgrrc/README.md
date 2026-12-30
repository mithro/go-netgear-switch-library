# Pages of a GS305EP and a GS308EPP

These are the PoE pages of two real switches, and the login page of one, saved by the
ntgrrc project (<https://github.com/nitram509/ntgrrc>, `test-data/`, commit
`11e4250`), under its MIT licence, which is in `LICENSE` here. The firmware of the switches is not
recorded there. The two pages of a switch are from different moments.

Changed here: the session hash is zeros, and every port name is "a name".

- `gs305ep_*.html`: a GS305EP. The `rand` of its login page is what the switch sent;
  each login gets another. Its status page may have been indented by hand.
- `gs308epp_*.html`: a GS308EPP, a sister model that this library does not
  support. It shows the state Disabled, and a sixth setting.
