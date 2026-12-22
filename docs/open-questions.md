# Open questions

| ID | Question | Affects | What the suite does meanwhile |
|---|---|---|---|
| Q-1 | Does procd restart mapagent and ieee1905d on an extender after a crash? A restart turns each crash into a short outage that a neighbour repeats; F-8 crashes the agent at every start. | REQ-AV-1, REQ-ASSOC-1 | treats any exit of either process as a failure |
| Q-2 | EasyMesh lets an agent act on a Client Association Event for a STA that joined another BSS. Should the agent take the event only from its controller or a known agent? | REQ-NOTIF-1 | reports the disconnect as a finding on both builds; no fix branch |
| Q-3 | The fixed ieee1905 validators refuse a request whose TLV holds trailing bytes. Do real controllers send such TLVs? | REQ-WALK-1 | the controls send TLVs that hold what they declare |
