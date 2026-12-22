# Security test ideas

| Idea | Source | Test or decision |
|---|---|---|
| Every count of a request TLV at 0 and 255, with no entry | T-10, F-11..F-17 | request/count_walk |
| Arrays of the steering handler at their size and past it | T-2, T-3 | steer/* |
| A field of 802.11 at its limit (SSID 32) and past it | T-5 | request/topology_ssid |
| State that the agent saves and reads back at start | T-7 | assoc/assoc_file |
| Loops that a length drives | T-8 | dpp/gas_comeback |
| Crypto of the onboarding with keys the attacker holds | T-9 | wsc/m2_padding |
| Resources that a neighbour adds without a limit | T-11 | qos/rule_limit |
| Actions on the Wi-Fi side that a 1905 message triggers | T-12 | topology/client_event |
| Steer a STA to a BSS of the attacker (BTM) | T-13 | rejected: a property of the role of the controller, D-9 |
| Backhaul steering with a bSTA the agent does not have | reading | not assessed: the lab has no bSTA (findings-intake.md) |
