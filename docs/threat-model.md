# Threat model

## Assets
- A1 availability of mapagent (backhaul, fronthaul configuration,
  steering of the STAs of an extender);
- A2 availability of ieee1905d (every 1905 service of the extender);
- A3 integrity of the memory of both processes;
- A4 the associations of the STAs of the extender.

## Entry points
| EP | Who reaches it | Auth |
|---|---|---|
| EP1 1905 CMDUs to the AL MAC or 01:80:c2:00:00:13 | any host on the LAN bridge or a Wi-Fi client of the extender | none before the parse |
| EP1c the CMDUs that the agent takes only from its controller | any host of EP1 that answers the AP-Autoconfiguration Search of the agent (D-17) | none in profiles 1 to 3 without 1905 security |
| EP2 ubus | local processes | ubus ACL, not tested |
| EP3 /etc/multiap/assoc_ctrl.json | the agent itself, from Client Association Control Requests of EP1 | none |

## Threats
| ID | EP | Threat | CWE | Asset | Control claimed | Test |
|---|---|---|---|---|---|---|
| T-1 | EP1 | A steering request for an unknown BSS makes the agent read a STA list that is not there (D) | CWE-476 | A1 | none | steer/steer_unknown_bss (F-1) |
| T-2 | EP1 | More STAs than MAX_STA overflow the error responses of a steering mandate (T, D) | CWE-787 | A1, A3 | none | steer/steer_mandate (F-2, F-3) |
| T-3 | EP1 | More STAs than the steer list holds overwrite struct agent (T, D) | CWE-787 | A1, A3 | none | steer/steer_opportunity (F-4) |
| T-4 | EP1 | More Channel Preference TLVs than MAX_RADIO overflow the responses on the stack (T, D) | CWE-121 | A1, A3 | none | request/chan_sel (F-5) |
| T-5 | EP1 | An SSID longer than 32 bytes overflows a stack buffer (T, D) | CWE-121 | A1, A3 | none | request/topology_ssid (F-6) |
| T-6 | EP1 | More element IDs than the queue entry holds overflow the heap (T, D) | CWE-122 | A1, A3 | none | request/beacon_elements (F-7) |
| T-7 | EP1, EP3 | Restricted STAs saved past the array crash the agent at every start (D) | CWE-121 | A1 | none | assoc/assoc_file (F-8) |
| T-8 | EP1 | A proxied GAS frame of whole fragments makes the agent loop for ever (D) | CWE-835 | A1 | none | dpp/gas_comeback (F-9) |
| T-9 | EP1c | An M2 padding byte larger than the plaintext makes the agent read outside it (I, D) | CWE-125 | A1 | Authenticator of the M2 (the attacker holds the keys of its own M2) | wsc/m2_padding (F-10) |
| T-10 | EP1, EP1c | Counts of requests without a validator walk past the TLV (I, D) | CWE-125 | A1 | map_cmdu_validate_parse (not registered for them) | request/count_walk (F-11..F-17) |
| T-11 | EP1 | Rules with no limit grow the memory of the agent (D) | CWE-770 | A1 | the agent reports 255 | qos/rule_limit (F-18) |
| T-12 | EP1 | A neighbour disconnects any STA of the extender with a Client Association Event (D, T) | CWE-284 | A4 | none | topology/client_event (F-19) |
| T-13 | EP1 | A neighbour poses as the controller (S) | CWE-306 | A1, A4 | none without 1905 security, by design | not tested as a defect, D-9; used by the tests of EP1c |

## Rating
Adjacent network, no privileges, no user action. The crashes end the
agent: AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H. T-7 keeps the agent down
across restarts until the file is removed. T-2, T-3, T-4 and T-5 write
attacker bytes; the plain build has a stack protector, and the suite
showed no control of the program counter (not measured beyond the crash).
T-12 needs no crash: a neighbour takes STAs off the extender at will.
