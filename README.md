# map-agent-ts

A [Test Environment](https://github.com/interpretica-io/test-environment)
suite for the EasyMesh agent of IOPSYS,
[multi-ap/map-agent](https://dev.iopsys.eu/multi-ap/map-agent), with
[multi-ap/ieee1905](https://dev.iopsys.eu/multi-ap/ieee1905) in front of
it, as an IOPSYS extender runs them: ubusd, a stand-in of wifimngr with a
fixed Wi-Fi state, ieee1905d with its map and topology extensions on the
LAN interface, then mapagent over ubus. The attacker is a LAN neighbour
that sends raw 1905 frames, and that makes itself the controller of the
agent where a request needs it.

The suite reproduces nineteen findings (docs/findings-intake.md) on the
upstream `devel` branches and checks their fixes on the branches `aob/*`
of the map-agent and ieee1905 forks.

## Groups

| Group | What it tests |
|---|---|
| host-baseline | the posture of the IUT agent: accounts, account integrity, file permissions, process owners |
| deployment | the image of each build, the DUT coming up as the init scripts start it, a controller that the agent finds |
| steer | Client Steering Requests: an unknown source BSS (F-1), more STAs than the error responses (F-2, F-3) and the steer list (F-4) hold |
| request | more Channel Preference TLVs than responses (F-5), an SSID past 32 bytes (F-6), more element IDs than a beacon request holds (F-7), counts past their TLV in seven requests (F-11..F-17) |
| assoc | restricted STAs past the array, read back at start (F-8) |
| dpp | a proxied GAS frame of whole fragments (F-9) |
| wsc | an M2 padding byte past the plaintext (F-10) |
| qos | more prioritization rules than the agent reports (F-18) |
| topology | a Client Association Event of a neighbour (F-19) |

Each test checks that the DUT reached the code under test (a trace line,
or `trace.target-not-reached`), that both daemons still run with no
sanitizer report, and that the agent still answers a ubus status call.

## How it reaches the DUT

No test runs a script. The DUT container and its processes are driven with
tsf-container (`tapi_container_run`, `tapi_container_job_exec`,
`tapi_container_job_filter`). The exceptions are single programs with an
argv array: the Docker network (D-5), the ubus CLI (D-16), dummy
interfaces (D-18) and a restart of the agent (D-19). The agent library
`agent/rpcs_mapa` adds three RPCs:

- `mapa_l2_send`: send whole Ethernet frames through a packet socket. The
  frames and TLVs are built on the engine
  (`map-agent-ts/lib/mapa_ts_wire.c`), the M2 too, with OpenSSL
  (`mapa_ts_wsc.c`).
- `mapa_l2_xchg`: send frames, then keep the 1905 frames of one type that
  the DUT sends: the AP-Autoconfiguration Search and the M1 (D-17).
- `mapa_proc_owners`: the UIDs, RSS and CPU time of every process.

## Images

    harness/make-src.sh <ieee1905-clone> <map-agent-clone> <libdpp-clone> <src>
    harness/build-lab.sh <src>

make-src.sh exports upstream `devel` (ieee1905 50e1c97, map-agent
1b58074, libdpp c59e005) and the commits with every fix branch merged.
build-lab.sh builds four images `aob-mapa-ts:{vuln,fixed}-{asan,plain}`
from the builder stage of the CI Dockerfile of map-controller
(`MAPA_TS_BUILDER`, default `aob-mapc-builder:22.04`), with the feature
flags of the CI (D-15) and the lab files of `harness/lab` (D-18).
`MAPA_TS_ONLY=vuln` or `fixed` builds the images of one build only.

## Run

TE next to the suite (`../test-environment`), both agents local and root:

    ./scripts/run.sh guess --cfg=localhost

`harness/gen-trc.py` writes `conf/trc.xml` from the package files and the
expected results. `scripts/check-ts-xml.py .` must print OK.

## Documents

`docs/` holds the requirements, the threat model, the findings and the
decisions the suite is built from.
