# Findings intake

Revisions: multi-ap/map-agent `devel` 1b58074, multi-ap/ieee1905 `devel`
50e1c97, multi-ap/libdpp `devel` c59e005. Fix branches in the clones of
map-agent and ieee1905, merged by harness/make-src.sh (MAPA_FIX,
I1905_FIX). Input not provided: an issue tracker export and a static
analyzer report. The findings come from reading the code and from runs.

Each finding was first run in the lab with ASan and UBSan, then made a
test. The verdict column is the result of the suite on the upstream build;
the fixed build passes each test.

| ID | Finding | CWE | Branch | Test | Verdict (upstream) |
|---|---|---|---|---|---|
| F-1 | agent_process_steer_request_tlv() reads the STA list of a request for an unknown source BSS that holds no STA | CWE-476 | map-agent aob/steer-request | steer/steer_unknown_bss | confirmed: SEGV |
| F-2 | agent_set_sta_resp() fills sta_resp[MAX_STA] (32) with one entry per STA of the request, up to 255 | CWE-787 | map-agent aob/steer-request | steer/steer_mandate_stock | confirmed: the plain build aborts with stack smashing at 200 STAs |
| F-3 | the not-found log of a STA reads the MAC address through the list head, which is no STA | CWE-125 | map-agent aob/steer-request | steer/steer_mandate | confirmed: SEGV in agent_set_sta_resp already at 32 unknown STAs, which fit the array |
| F-4 | an opportunity request adds every STA to a->sta_steer_list[32] with no bound and writes into struct agent past it | CWE-787 | map-agent aob/steer-request | steer/steer_opportunity | confirmed: SEGV in agent_set_sta_resp at 200 STAs (a scratch run crashed later in ubus_cmp_id) |
| F-5 | handle_channel_sel_request() keeps one response per Channel Preference TLV in channel_resp[MAX_RADIO] (20) | CWE-787 | map-agent aob/channel-select-resp | request/chan_sel | confirmed: stack-buffer-overflow WRITE |
| F-6 | handle_topology_response() copies an SSID of up to 255 bytes into ssid[33] | CWE-787 | map-agent aob/topology-ssid | request/topology_ssid | confirmed: stack-buffer-overflow WRITE |
| F-7 | agent_add_sta_bcn_req() copies up to 255 element IDs into element[128] | CWE-787 | map-agent aob/beacon-query-element | request/beacon_elements | confirmed: heap-buffer-overflow WRITE |
| F-8 | assoc_ctrl_read_restrictions() reads every STA of /etc/multiap/assoc_ctrl.json into fr[32] at start | CWE-787 | map-agent aob/assoc-ctrl-file | assoc/assoc_file | confirmed: stack-buffer-overflow WRITE, at every start |
| F-9 | dpp_send_gas_comeback_responses() takes the last fragment as len % DPP_FRAG_SIZE: 0 for a whole number of fragments, and the loop never ends | CWE-835 | map-agent aob/dpp-gas-comeback | dpp/gas_comeback | confirmed: the agent spins, no ubus answer |
| F-10 | wsc_process_m2() subtracts the padding byte from the plaintext length with no check | CWE-125 | ieee1905 aob/wsc-m2-padding | wsc/m2_padding | confirmed: heap-buffer-overflow READ in wsc_process_m2 |
| F-11 | no validator for the Unassociated STA Link Metrics Query: the handler walks the channels the TLV declares | CWE-125 | ieee1905 aob/agent-request-tlvs | request/count_walk unassoc | confirmed: heap-buffer-overflow READ |
| F-12 | no validator for the CAC Request: the handler walks the radios the TLV declares | CWE-125 | ieee1905 aob/agent-request-tlvs | request/count_walk cac | confirmed: heap-buffer-overflow READ in agent_get_radio |
| F-13 | no validator for the Channel Selection Request: the op classes of a Channel Preference TLV | CWE-125 | ieee1905 aob/agent-request-tlvs | request/count_walk chan_pref | confirmed |
| F-14 | the Beacon Metrics Query checker counts 2 + len per AP Channel Report, the spec and the agent 1 + len, and no validator runs it | CWE-125 | ieee1905 aob/agent-request-tlvs | request/count_walk bcn_report | confirmed |
| F-15 | no validator for the Client Steering Request: the target BSSs | CWE-125 | ieee1905 aob/agent-request-tlvs | request/count_walk steer_target | confirmed |
| F-16 | the AP MLD Configuration checker is a stub (return 0) | CWE-125 | ieee1905 aob/agent-request-tlvs | request/count_walk_ap_mld | confirmed: heap-buffer-overflow READ in mlo_process_ap_mld_config (needs the controller role) |
| F-17 | the bSTA MLD Configuration checker is a stub (return 0) | CWE-125 | ieee1905 aob/agent-request-tlvs | request/count_walk bsta_mld | confirmed: heap-buffer-overflow READ in mlo_process_bsta_mld_config (needs the controller role) |
| F-18 | qos_add_dscp_rule() adds every new rule with no limit, the agent reports 255 | CWE-770 | map-agent aob/qos-rule-limit | qos/rule_limit | confirmed: 300 requests add more than 255 rules |
| F-19 | handle_topology_notification() disconnects an associated STA on a Client Association Event of any neighbour | CWE-284 | none (Q-2) | topology/client_event | confirmed on both builds |

Observations, not in the suite:

- cntlrsync.c of ieee1905 removes the padding of a sync M2 the same way as
  F-10 (by reading, not run; the agent does not build it in the lab).
- The PROFILE2_STEERING_REQ checker of ieee1905 compares the length with
  pos + n * 9 and misses the byte of the target count (by reading). It is
  not registered, so no validator runs it.
- agent_set_sta_resp() never resets `found` per STA, so after the first
  known STA it reports no unknown STA (by reading).
- dscp_pcp2qosmap(): the pcp value is clamped, no over-read (refuted by
  reading).
- The backhaul steer path with an uninitialised fail_bk.ifname: not
  assessed.
