# Domain

## Product
IOPSYS map-agent is the EasyMesh agent of IOPSYS OpenWrt-based extenders
and gateways. It runs next to ieee1905d, the IEEE 1905.1 daemon of the
same vendor, and wifimngr, which owns the radios. ieee1905d receives and
sends the 1905 CMDUs and hands the Multi-AP CMDUs to the agent over ubus
through its map extension. The agent searches for a controller, takes its
Wi-Fi configuration with WSC M1/M2, reports the topology and its STAs, and
carries out the requests of the controller: steering, channel selection,
metrics, QoS, DPP onboarding of new devices. A failure of the agent takes
the Wi-Fi of the extender out of the mesh until a restart.

## Actors
- The controller: one device of the mesh, which the agent takes from the
  first answer to its AP-Autoconfiguration Search. Without 1905 security
  nothing authenticates it.
- Other agents and any host on the LAN bridge: every Ethernet host and
  every Wi-Fi client of the extender reaches the 1905 multicast address
  01:80:c2:00:00:13 and the AL MAC of the extender. Nothing authenticates a
  CMDU before ieee1905d and the agent parse it.
- STAs: Wi-Fi clients of the extender, whose associations the agent
  controls.
- The administrator: UCI files in /etc/config, ubus calls on the device.

## Interfaces
| Interface | Spec | Under test |
|---|---|---|
| 1905 CMDUs, ethertype 0x893a, on every al-iface | IEEE 1905.1-2013, EasyMesh R6 | yes (EP1, EP1c) |
| WSC M2 inside the AP-Autoconfiguration WSC CMDU | WSC 2.0.7 | yes (EP1c) |
| ubus objects map.agent, wifi.* (wifimngr) | no spec | the agent side of wifi.*, through a stand-in (D-18) |
| /etc/multiap/assoc_ctrl.json | no spec | yes, through the agent (EP3) |
| UCI /etc/config/ieee1905, mapagent, wireless | no spec | deployment only |

## Data
The agent holds the network credentials it gets in M2, the state of its
radios and STAs, and the restricted STAs of its BSSs. Availability of the
agent and of ieee1905d, integrity of their memory and the associations of
the STAs are the assets (threat-model.md).

## Lifecycle
Install by the IOPSYS feed. First start: ubusd, wifimngr, ieee1905d with
its extensions, then mapagent, which subscribes to the map extension and
searches for a controller. Normal operation: requests of the controller,
reports of the agent. A restart reads the saved restricted STAs back
(assoc/assoc_file). Update and reset are not in scope (no image of the
device in the lab).

## Standards
IEEE 1905.1 and EasyMesh R6 for the formats, WSC 2.0.7 for M2.
ETSI EN 303 645 provisions 5.6 (minimize exposed attack surfaces) and 5.9
(make systems resilient to outages) for the availability requirements.

## Domain pitfalls
Counts in a TLV that index fixed arrays. Length fields that the parser
trusts more than the buffer. Validators that are not registered or are
stubs. A controller that any neighbour can become. State saved to a file
and read back with no bound. Loops driven by a length.
