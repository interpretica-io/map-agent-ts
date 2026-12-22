# Requirements register

Sources: U = the user's request (reproduce the findings of map-agent, fix
them, prove each one with a test); S = specification (IEEE 1905.1,
EasyMesh R6, WSC 2.0.7); E = ETSI EN 303 645; K = finding
(findings-intake.md); D = derived; A = assumption (open-questions.md).

| ID | Source | Text | Class | Risk | Assessment | Verification |
|---|---|---|---|---|---|---|
| REQ-STEER-1 | U, K F-1 | The agent answers a Client Steering Request for a source BSS it does not have and reads no STA list that the request does not hold. | robustness | high | verifiable | steer/steer_unknown_bss |
| REQ-STEER-2 | U, K F-2, F-3 | The agent keeps one error response per STA of a steering mandate, for up to 255 STAs, inside its array. | security | high | verifiable, limit at 32 and 200 | steer/steer_mandate, steer/steer_mandate_stock |
| REQ-STEER-3 | U, K F-4 | The agent adds a STA of a steering opportunity to its steer list only while the list has room. | security | high | verifiable, limit at 32 and 200 | steer/steer_opportunity |
| REQ-CHSEL-1 | U, K F-5 | The agent keeps at most MAX_RADIO (20) Channel Selection responses and drops the TLVs past them. | security | high | verifiable, limit at 20 and 21 | request/chan_sel |
| REQ-SSID-1 | U, K F-6, S IEEE 802.11 | The agent skips a BSS of a Topology Response whose SSID is longer than 32 bytes. | security | high | verifiable, limit at 32 and 255 | request/topology_ssid |
| REQ-BCN-1 | U, K F-7 | The agent drops a Beacon Metrics Query with more element IDs than its queue entry holds (128). | security | high | verifiable, limit at 128 and 255 | request/beacon_elements |
| REQ-ASSOC-1 | U, K F-8 | At start the agent reads no more restricted STAs from its file than its array holds (32), and starts. | security | high | verifiable, limit at 32 and 64 | assoc/assoc_file |
| REQ-DPP-1 | U, K F-9 | The agent sends the rest of a proxied GAS frame as its last comeback fragment and keeps serving for any frame length. | availability | high | verifiable, 1018 and 1019 | dpp/gas_comeback |
| REQ-M2-1 | U, K F-10, S WSC 2.0.7 | The agent (wsc_process_m2() of ieee1905) refuses an M2 whose padding byte is larger than the plaintext allows, before it removes the padding. | security | high | verifiable, 16 and 255 | wsc/m2_padding |
| REQ-WALK-1 | U, K F-11..F-17 | ieee1905 refuses an Unassociated STA Link Metrics Query, CAC Request, Channel Selection Request, Beacon Metrics Query, Client Steering Request, AP MLD or bSTA MLD Configuration Request whose TLV declares more entries than it holds; the agent reads no entry past the TLV. | security | high | verifiable | request/count_walk, request/count_walk_ap_mld |
| REQ-QOS-1 | U, K F-18 | The agent keeps no more Service Prioritization rules than it reports it supports (255). | availability | medium | verifiable, 255 and 300 | qos/rule_limit |
| REQ-NOTIF-1 | U, K F-19, A Q-2 | The agent does not disconnect an associated STA on a Client Association Event of a neighbour that is not its controller. | security | medium | verifiable; the spec intent is open (Q-2) | topology/client_event |
| REQ-AV-1 | E 5.9, D | After each test CMDU, mapagent and ieee1905d still run, no sanitizer report appears, and the agent answers a ubus status call. | reliability | high | verifiable | every test of the bug groups and deployment/smoke (mapa_ts_judge) |
| REQ-DEP-1 | D (deployment) | ubusd, the Wi-Fi stand-in, ieee1905d and mapagent start in the order of the IOPSYS init scripts, the agent subscribes to the map extension, finds a controller and sends its M1. | installability | high | verifiable | deployment/dut_up, deployment/smoke |
| REQ-DEP-2 | D (deployment) | Every file of the manifest is in the image, a regular file, executable where it must be, not writable by group or others. | installability | medium | verifiable | deployment/install_manifest |
| REQ-HOST-1..4 | D (suite rule) | Host posture of the IUT agent: accounts, account integrity, file permissions, process owners. | security (posture) | medium | verifiable | host-baseline/* |
| REQ-AUTH-1 | S EasyMesh R6 | A neighbour cannot pose as the controller. | security | high | excluded: profiles 1 to 3 without 1905 security have no authentication of the controller by design (D-9) | none |
