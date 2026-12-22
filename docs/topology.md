# Topology

| Role | Agent | Placement | Privilege | Used by | Why separate |
|---|---|---|---|---|---|
| IUT | Agt_A | local (lab host) | root (sudo): Docker | every test: runs and reads the DUT container | the machine under test |
| ATTACKER | Agt_X | local (lab host), sends and receives on the host side of bridge `mapats0` | root (sudo): packet socket | every bug group, deployment/smoke | the LAN neighbour of EP1: frames come over the bridge, as from another LAN host, not from inside the namespace of the DUT |

The DUT (ubusd, the Wi-Fi stand-in, ieee1905d, mapagent) runs in the
container `map-agent-ts-dut` on the internal network `map-agent-ts`. Both
agents are on one host. The attacker reaches the DUT over a real L2 path
(bridge, container veth), which is what EP1 needs. It also receives what
the agent sends to the 1905 multicast address and to the controller it
took, through the same bridge (D-17).
