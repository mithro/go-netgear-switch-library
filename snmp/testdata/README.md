# SNMP captures

Answers of real switches, copied byte for byte from the Python library's
`tests/fixtures/snmp/`. All were read on 30 December 2026.

- `{gs728tpp,gsm7228ps,gsm7252ps,m4300_16x}_poe.txt`: columns 7 (priority) and
  10 (class) of pethPsePortTable, then the whole pethMainPseTable. From Python
  PR #39.
- `gsm7252ps_s2_main_pse.txt`: pethMainPseTable of a second GSM7252PS. From
  Python PR #44.
