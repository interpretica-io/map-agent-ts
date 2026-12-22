# Decisions

## D-1 Standards
IEEE 1905.1, EasyMesh R6 and WSC 2.0.7 for the formats. ETSI EN 303 645
provisions 5.6 and 5.9 as the source of the availability requirement. No
certification target.

## D-2 How the DUT is run: tsf-container
Options: run the daemons as tapi_job on the IUT host (their libraries are
only in the build image), a VM, a container. Choice: a Docker container
started with `tapi_container_run()`, the processes started inside with
`tapi_container_job_exec()` and read through `tapi_container_job_filter()`.
A fresh container per test resets the state of the agent. `--log-driver
none`, 1 GB and 2 CPUs: a DUT that faults in a loop must not fill the disk
or load the lab host. Verified by deployment/dut_up.

## D-3 Deployment is the IOPSYS CI build, not the OpenWrt feed
No IOPSYS image runs in the lab. The suite reproduces what the feed
installs: make install of ieee1905 with HAS_WIFI, HAS_UBUS and
EXTENSION_ALLOWED, the mapagent binary, EASYMESH_VERSION=6, UCI files for
ieee1905 (AL MAC aa:aa:aa:20:20:20, al-iface eth0), mapagent (profile 3,
al_bridge eth0, one 5 GHz radio and AP test5) and wireless.

## D-4 Topology: an internal Docker network and a host-side attacker agent
The DUT sits on an internal Docker network (`map-agent-ts`, bridge
`mapats0`, no route out). The attacker agent sends and receives whole
Ethernet frames on the host side of the bridge with its own RPCs
(`mapa_l2_send`, `mapa_l2_xchg`, a packet socket). The bridge forwards them
as a LAN switch does.

## D-5 The Docker network is created with the docker CLI (exception to the hard rule)
Need: create and remove one Docker network. Checked: tapi_container (no
network create), tapi_cfg (no Docker objects), a native RPC (a client of
the Docker HTTP API for one call is not worth a module). Command:
`docker network create --internal -o com.docker.network.bridge.name=mapats0
map-agent-ts`, once in the prologue, through `tapi_job_simple_create()`
with an argv array and no shell. `docker network rm map-agent-ts` in
the epilogue, `docker rm -f map-agent-ts-dut` before a run of the DUT.
Output is not parsed: only the exit status is checked (`docker_cli()` in
lib/mapa_ts.c).

## D-6 Frames and the M2 are built on the engine
The 1905 frames and TLVs are built in lib/mapa_ts_wire.c, the M2 of a
registrar in lib/mapa_ts_wsc.c with OpenSSL (pure logic). The attacker
agent only moves whole frames. A test reads what it sends as typed
parameters.

## D-8 Sanitizer settings of the DUT
ASAN_OPTIONS: detect_leaks=0 (the container goes away under the
processes), abort_on_error=0 and handle_segv=1 (the report names the
function), the suppression file of D-15. UBSAN_OPTIONS:
print_stacktrace=1. A report ends the process, and mapa_ts_judge() names it
(D-14).

## D-9 A neighbour can pose as the controller
EasyMesh profiles 1 to 3 without 1905 security have no authentication of
the controller. Posing as the controller (T-13) is a property of the
design, not a defect of the code. The tests of EP1c use it to reach the
handlers that the agent runs only for its controller (D-17).

## D-10 Evidence that the test reached its target
No uprobes: the binaries in the container are not reachable by the tracefs
of the agent without host PID namespace work. Each test requires a line of
the code under test at the trace level of its process (mapagent
-vvvvvv): a handler logs `handle_<cmdu>: --->` when it starts, the M2 path
logs `handle_ap_autoconfig_wsc: found radio`, the agent logs `new
controller found` when it takes a controller and `DSCP rule added` for each
QoS rule. ieee1905d logs `'mapagent' subscribed`. The stand-in of wifimngr
logs `call: <object> <method>`. Without the line the test fails with
`trace.target-not-reached`. ASan stack frames name the function on a
crash. A handler logs its entry before map_cmdu_validate_parse(), so on
the fixed build the entry line proves the CMDU arrived, and the absence of
a crash with the validator in place is the result.

## D-11 Builds
Four images, `aob-mapa-ts:<build>-<san>`: upstream and fixed, each with the
flags of the CI (plain) and with ASan and UBSan. harness/make-src.sh makes
the source trees from the clones (the fixed tree merges every aob/*
branch), harness/build-lab.sh builds the images from the builder stage of
the CI Dockerfile of map-controller. FORTIFY is off in the ASan builds.
-Werror is removed from the three trees so a warning of the sanitizer
build does not stop it (the fix branches of map-agent build with -Werror:
checked in the lab). The plain build shows what an extender sees, the
ASan build shows where.

## D-12 "Still serves" means an answer to a ubus status call
After the test CMDU the suite calls `ubus call map.agent status` in the
DUT (D-16) for up to 15 s. A crash ends the process; a loop (F-9) leaves
it running with no answer. Both fail the test.

## D-13 Which builds each group runs
The groups of the findings run both builds with ASan, because they compare
a defect with its fix. Where the plain build behaves another way on an
extender (F-2: the stack protector aborts), a `_stock` run adds the plain
builds. The deployment group runs all four images.

## D-14 Verdicts of a crash
`mapa_ts_judge()` turns the end of a process into one verdict: `<process>
ended: AddressSanitizer <kind> <READ|WRITE> in <function>`, `<process>
ended: glibc <message>` or `<process> ended with status N`. The function is
the first frame of the ASan report outside the sanitizer and libc. No
address, no PID and no time is in a verdict, so TRC matches it on every run.

## D-15 The images carry the feature flags of the CI
The images build ieee1905 with DYNAMIC_CNTLR_SYNC_CONFIG, libdpp (devel
c59e005) and mapagent with USE_LIBDPP, AGENT_ISLAND_PREVENTION,
AGENT_DYNAMIC_CNTLR, AGENT_SYNC_DYNAMIC_CNTLR_CONFIG and
UNASSOC_STA_CONT_MONITOR, as the map-agent CI does. F-9 needs USE_LIBDPP.
With USE_LIBDPP the agent calls ecc_key_print() of libeasy at start, and
ASan reports a read past a string with no NUL there (seen in
map-controller-ts). The images carry the suppression file
/etc/map-agent-ts/asan.supp with the one line
`interceptor_via_fun:ecc_key_print`, and lib/mapa_ts.c passes it in
ASAN_OPTIONS.

## D-16 The ubus CLI in the DUT (exception to the hard rule)
Need: ask the agent whether it still serves (D-12) and make the stand-in
of wifimngr send the event of a DPP Presence Announcement (dpp/
gas_comeback). Checked: tapi_rpc (the ubus socket is inside the DUT
container, and the agent host has no libubus), a native RPC with libubus
(the agent host would need libubus and the socket of the container). The
ubus CLI is the management interface of the agent and the bus that
wifimngr sends its events on. Commands: `ubus -t 5 call map.agent status`
and `ubus send wifi.sta {"ifname":"test5","event":"action","data":
{"macaddr":"02:44:00:00:00:01","raw":"0409506f9a1a010d"}}`, in the DUT
through `tapi_container_job_exec()` with an argv array and no shell, in
one function, mapa_ts_ubus() in lib/mapa_ts.c. Only the exit status is
read: 0 is an answer, 7 (UBUS_STATUS_TIMEOUT) is no answer, any other
status is a test error.

## D-17 The attacker becomes the controller of the agent
The agent takes several CMDUs (AP MLD and bSTA MLD Configuration, the M2)
only from the AL MAC of its controller, and it takes as its controller the
first host that answers its AP-Autoconfiguration Search with a matching
message id and the controller service. The Search goes to the 1905
multicast address, so any neighbour sees it. mapa_ts_become_cntlr() reads
one Search with mapa_l2_xchg, then sends 300 AP-Autoconfiguration
Responses for the message ids from the one it saw (the agent searches
again at once, each time with a new id), and waits for the line `new
controller found`. The M1 that the agent then sends goes to the AL MAC of
the attacker; mapa_l2_xchg reads it through the same socket, which it
opens before the Responses go out.

## D-18 The Wi-Fi side of the agent is a stand-in of wifimngr
Need: an agent with a radio, a BSS and associated STAs, without Wi-Fi
hardware and without wifimngr (which needs nl80211). Checked:
mac80211_hwsim in the container (the lab rule allows radio work only on
hwsim, and wifimngr is not built in the lab), libwifi (no ubus objects).
Choice: harness/lab/fakewifi.c, a ubus server that publishes
wifi.radio.test5 and wifi.ap.test5 and answers each method with a JSON
file of /etc/map-agent-ts/wifi. The files give one 5 GHz radio
02:00:00:00:05:00, one BSS aa:bb:cc:dd:ee:ff and two STAs. It prints one
line per call, which topology/client_event reads (D-10). The agent also
needs the netdevs test5 and test2 that /etc/config/wireless names: the
suite adds them as dummy interfaces with `ip link add <name> type dummy`
and `ip link set <name> up` in the DUT (tapi_container_job_exec(), argv,
no shell; only the exit status is read). tapi_cfg has no access to the
network namespace of the container.

## D-19 A restart of the agent ends it with pkill (exception to the hard rule)
Need: end mapagent in the DUT and start it again in the same container
(assoc/assoc_file), as a reboot does. A kill of the docker exec job on the
IUT agent does not reach the process in the container. Checked:
tapi_container (no signal to one process), tapi_job (the job is the docker
exec client). Command: `pkill -x mapagent` in the DUT through
tapi_container_job_exec(), argv, no shell; only the exit status is read,
and the suite then waits for the job of the agent to end.
