# Traceability

## Requirement to tests
| Requirement | Tests |
|---|---|
| REQ-STEER-1 | steer/steer_unknown_bss |
| REQ-STEER-2 | steer/steer_mandate, steer/steer_mandate_stock |
| REQ-STEER-3 | steer/steer_opportunity |
| REQ-CHSEL-1 | request/chan_sel |
| REQ-SSID-1 | request/topology_ssid |
| REQ-BCN-1 | request/beacon_elements |
| REQ-WALK-1 | request/count_walk, request/count_walk_ap_mld |
| REQ-ASSOC-1 | assoc/assoc_file |
| REQ-DPP-1 | dpp/gas_comeback |
| REQ-M2-1 | wsc/m2_padding |
| REQ-QOS-1 | qos/rule_limit |
| REQ-NOTIF-1 | topology/client_event |
| REQ-AV-1 | every test of the bug groups, deployment/smoke |
| REQ-DEP-1 | deployment/dut_up, deployment/smoke |
| REQ-DEP-2 | deployment/install_manifest |
| REQ-HOST-1..4 | host-baseline/accounts, account_integrity, fs_perm, proc_owners |
| REQ-AUTH-1 | excluded (D-9) |

## Test to finding and fix
| Test | Findings | Fix branch |
|---|---|---|
| steer/steer_unknown_bss | F-1 | map-agent aob/steer-request |
| steer/steer_mandate* | F-2, F-3 | map-agent aob/steer-request |
| steer/steer_opportunity | F-4 | map-agent aob/steer-request |
| request/chan_sel | F-5 | map-agent aob/channel-select-resp |
| request/topology_ssid | F-6 | map-agent aob/topology-ssid |
| request/beacon_elements | F-7 | map-agent aob/beacon-query-element |
| assoc/assoc_file | F-8 | map-agent aob/assoc-ctrl-file |
| dpp/gas_comeback | F-9 | map-agent aob/dpp-gas-comeback |
| wsc/m2_padding | F-10 | ieee1905 aob/wsc-m2-padding |
| request/count_walk* | F-11..F-17 | ieee1905 aob/agent-request-tlvs |
| qos/rule_limit | F-18 | map-agent aob/qos-rule-limit |
| topology/client_event | F-19 | none (Q-2) |
