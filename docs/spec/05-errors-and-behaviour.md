# Spec 05 - Errors and communication behaviour

Source evidence: research/04 (primary), research/01 §3.3-3.4, research/03 §2. Citations are printed pages.

## 1. End-code handling

| Fact | Cite |
|---|---|
| End code 0000H = success; otherwise it carries the access destination's error code | [SLMP §4.2 p.29; MC §5.3 p.44] |
| SLMP and MC contain no code table; codes are in each module/CPU manual | [SLMP §4.2 p.29; §6 p.206; MC §5.3 p.44] |
| If several errors occur, the first detected is returned | [MC §5.3 p.44] |
| Error response carries the error-station route + command + subcommand (spec/02 §4) | [SLMP §4.2 p.29] |
| Namespaces: C000H-CFFFH detected by the communicating module / relay; 4000H-4FFFH detected by the CPU (not stored in SD0); 1000H-3FFFH self-diagnostic, not request errors | [IQR-ETH §3.5 p.452-462; IQR-CPU §34.4 p.541; QNU-Y §5.1.4 p.63] |
| QnU also returns 0050H (bad command/response type in subheader) and 0055H (write in RUN refused) | [QNU-Y §5.1.4 p.63] |
| C06FH (ASCII/binary mismatch) is logged in the PLC and **no response** is returned (QnU, FX5) | [QNU-Y §5.1.4 p.63-64; FX5 §47.1 p.840] |

### 1.1 1E end codes (`Family=FX3`, FX3U-ENET-ADP)

The 1E response carries a 1-byte end code; with 5BH an abnormal code byte and `00` follow (spec/02 §7) [FX3-ADP §7.3.3 p.61; §10.3.3 p.161].

| End code | Meaning [FX3-ADP §10.3.2 p.160] | Bench (L4 log 2026-11-26) |
|---|---|---|
| 00H | normal completion | `81 00 ...`, `80 00 ...` |
| 50H | command/response type in the subheader not within 00H-05H, 13H-16H | 3E/4E/3E-ASCII sent to the ADP: `D0 50`, `D4 50`, `B5 50` |
| 54H | ASCII mode: received ASCII not convertible to binary | - |
| 56H | device designation incorrect | - |
| 57H | points over the per-command limit; head + points beyond the last device number; odd point count on C200-C255; command byte length wrong; write data count differs from the points field | D0 x 65 -> `81 57` (over 64); D7999 x 2 -> `81 57` (D7999/D8000 mix, which the manual forbids without naming a code [FX3-ADP §7.5.1 p.71]) |
| 58H | head device number outside the allowed range; word device in a bit-unit command; bit-device head not a multiple of 16 in a word-unit command | D99999 -> `81 58` |
| 5BH | ADP and PLC cannot communicate, or the PLC cannot process the request; abnormal code follows | PC No. 01H -> `81 5B 10 00` |
| 60H | ADP-to-PLC time exceeded the monitoring timer | - |

| Abnormal code (after 5BH) | Meaning [FX3-ADP §10.3.3 p.161] |
|---|---|
| 10H | PC No. not FFH (bench: confirmed, above) |
| 11H | mode error: request received but ADP-PLC communication failed (noise etc.); communicate again |
| 18H | remote error: remote RUN/STOP not accessible, PLC in error |

The 1E range is 50H-60H for end codes and 10H-18H for abnormal codes [FX3-ADP §7.3.3 p.61]. The ADP error log codes 2551-2560 (decimal) describe the same causes [FX3-ADP §10.3.1 p.158]; they are not sent on the wire. For QnU 1E (not v1) the codes are 54H-58H, 5BH with 2-byte abnormal codes 4000H-4FFFH / C080H / C201H [QNU-Y §5.1.4 p.65].

## 2. Error categories and client action - DECISION

Categories group the codes from the cited lists. The action column is the service behaviour; manual remedies are in the cited tables.

| Category | Codes (examples) | Service action |
|---|---|---|
| Request error (permanent) | C050H, C051H-C054H, C056H, C057H, C058H, C059H, C05AH-C05DH, C05FH, C060H, C061H, C070H-C075H, C0D8H, C0D9H, 0050H, 4001H-4005H, 4030H-4032H, 4040H-4044H, 40C0H-40D1H | Fail the command, no retry; log code + command + resource. Usually a profile or family mismatch. |
| Write refused | 0055H, 4010H, 4013H, 4033H, 4035H, 4036H; iQ-R/FX5 equivalent OQ-24 | Fail write, no retry; message points to guides/plc-setup.md (write-in-RUN / write protect). |
| Busy / transient | 4004H (CPU starting), 4006H, 4008H (CPU busy), C0B2H (buffer full), C04CH (FX5-ENET send buffer full) | Retry with backoff up to `Retries`; C0B2H also means: never pipeline (§4). |
| Timeout at PLC | C05EH (monitoring timer expired) | Retry once; persistent -> log hint to raise `MonitoringTimer`. |
| Routing (permanent) | C0D3H/C0D4H (> 7 relays), C842H (no routing), C0B3H | Fail; config error on access route. |
| Remote password | C201H (locked) | Unlock, then retry the command once. |
| Remote password failure | C200H, C202H-C205H, C208H, C810H-C816H | Do **not** retry automatically; set device OperatingState DOWN; log. Rationale: retries count towards lock-out (§6). |
| Transport | no response, TCP reset, timeout | Reconnect policy §5. |
| Unknown | anything else | Fail, pass code through as hex. |

Code sources: module codes [IQR-ETH §3.5 p.452-462]; CPU codes [IQR-CPU §34.4 p.541-546]; QnU [QNU-Y §5.1.4 p.63-64]; FX5 [FX5 §47.1 p.837-841]. QnU 4xxxH texts: OQ-36. FX5 CPU-port C05EH/C057H: OQ-33.

Error text format (DECISION): `melsec: end code C056H (request error) cmd=0401 sub=0000 station=00/FF/03FF/00` - always hex, always with the responding route.

1E (`Family=FX3`) categories (DECISION): 50H, 54H, 56H, 57H, 58H and 5BH/10H, 5BH/18H = request error (permanent, no retry); 5BH/11H = busy/transient (retry with backoff); 60H = timeout at PLC (retry once, then hint to raise `MonitoringTimer`). Error text: `melsec: 1E end code 5BH abnormal 11H (transient) cmd=01H`.

## 3. Timeouts and retries

| Fact | Cite |
|---|---|
| Monitoring timer: PLC-side wait for the access destination (spec/02 §5) | [SLMP §4.1 p.25] |
| If no response arrives, resend after the time set by the monitoring timer | [SLMP §3.3 p.16; MC §3.2 p.26] |
| iQ-R module timers: response monitoring 30 s, TCP resend 10 s, TCP ULP 30 s, end 20 s; rule response monitoring >= ULP >= end >= resend; client timeout should exceed module ULP x number of TCP segments | [IQR-ETH §2.3 p.396-397] |
| CPU Ethernet may be delayed up to 500 ms when a destination does not respond | [QNU-Y §2 p.22; FX5 §2.1 p.27] |

DECISION:
- `Timeout` (client response timeout, ms) default 5000; must be > `MonitoringTimer` x 250 ms; validated at device add.
- `Retries` default 1 for transient categories only.
- After a timeout on **3E over TCP** the connection is closed and reopened, because a late response cannot be told apart from the next one. With 4E the late response is dropped by serial No. On UDP the socket is re-created so late datagrams are discarded.

## 4. Pipelining and serial numbers

| Fact | Cite |
|---|---|
| 4E serial No. in the request is echoed in the response; 3E has none | [SLMP §3.3 p.16; §4.1 p.19; §4.2 p.27] |
| E71: use 4E to send requests without waiting | [MC §3.2 p.26] |
| Commands per connection when sending ahead = 1 + floor(receive buffer / connections used): RJ71EN71 190, QJ71E71-100/LJ71E71-100 57, Q03UDV-Q26UDPV 576, RCPU 32, LHCPU 32; exceeding may give an error or no response | [SLMP §3.3 p.16 (image)] |
| UDP on L/QnU built-in: a new request before the previous response on the same port is discarded | [QNU-X §5.1.3 p.59; L-ETH p.40] |
| FX5 UDP: new request while waiting is discarded | [FX5 §6.5 p.107] |
| iQ-R auto-open UDP port: one request at a time, others wait | [IQR-ETH §1.2 p.33] |
| Response order for pipelined 4E | OQ-08 |

DECISION: v1 keeps **one outstanding request per connection** for all frames. 4E serial Nos. are still incremented per request and checked on receipt. Rationale: response order is undocumented (OQ-08), UDP paths discard overlapping requests, and C0B2H guidance says to wait. Throughput comes from request merging (spec/04 §6). Pipelining is a v2 option for 4E/TCP.

## 5. Connection management

| Fact | Cite |
|---|---|
| TCP: client opens, sends, closes; UDP: no connection, no delivery check | [SLMP §3.1-3.2 p.14-15] |
| Connection limits: spec/01 §2. Too many TCP connections lengthen timeout detection | [QNU-Y §3.6 p.46; FX5 §2.1 p.28] |
| QnU: excess connection is closed immediately; request before wait-for-open gets a forced close | [QNU-Y §7.3 p.98] (socket chapter; SLMP behaviour OQ-31) |
| After a client-only disconnect the module keeps its side if the new Active open comes from another IP/port | [IQR-ETH §3.4 p.435]; consequence OQ-34 |
| Remote RESET over TCP ends the connection | [SLMP §5.6 p.131] |
| Replacing a device with the same IP but new MAC may need restarting the network devices | [SLMP §3.3 p.16] |
| FX3U-ENET-ADP: at most 4 connections (open settings); TCP connections beyond the configured number may lengthen timeouts or cause sudden timeouts on another device | [FX3-ADP §6.11 p.49; §6.12 p.51]; observed once on 2026-11-25: a 15H request got no reply after many rapid connections (OQ-48) |
| FX3U-ENET-ADP closes a TCP connection on KeepAlive timeout (probe 5 s after the last message, every 5 s, close after 45 s), on close/RST, on a repeated active open from the same IP and port, or when ACKs are missing for 30 s | [FX3-ADP §6.12 p.51] |

DECISION:
- One connection per EdgeX device, opened lazily on first command, kept open, shared by all commands to that device under a mutex.
- Reconnect with exponential backoff 1 s -> 30 s (configurable). Because stale PLC-side slots can persist until KeepAlive expiry (QnU/FX5 45 s; iQ-R default start 600 s), the backoff must keep trying beyond that window rather than giving up.
- Connection health: on `AddDevice` and after reconnect, send 0101 Read type name; log model name/code. `Family=FX3` has no 0101; its connect check is 15H read PLC model code [FX3-ADP §7.6.3 p.90] (OQ-50 resolved, open-questions C-18); a code other than F3H is logged as a warning.
- Several EdgeX devices pointing at one PLC each use a connection slot; the user guide must say so.

## 5a. Session procedure (connect, read/write, close)

| Step | TCP | UDP | Cite |
|---|---|---|---|
| 1 | Client active-opens a connection; PLC side passive-opens | no connection | [SLMP §3.1 p.14; §3.2 p.15] |
| 2 | If a remote password is set: Unlock (1630) | same (unlock held until 10 min without communication) | [MC §11.3 p.179; FX5 §13.2 p.248] |
| 3 | Send request (spec/02 §2 + spec/03 §3), receive and check the response; repeat as needed | same | [SLMP §3.1 p.14; §3.2 p.15] |
| 4 | No response: resend after the monitoring-timer time | same | [SLMP §3.3 p.16] |
| 5 | If a remote password is set: Lock (1631); closing a TCP connection also locks automatically | Lock (1631) | [MC §11.3 p.179; FX5 §13.2 p.248] |
| 6 | Client closes the connection | client ends processing | [SLMP §3.1 p.14; §3.2 p.15] |

The service's own choices for each step (lazy open, 0101 check, reconnect) are the DECISIONs in §5 and §7.

## 6. KeepAlive

| Family | Behaviour | Cite |
|---|---|---|
| QnU built-in, FX5 | TCP KeepAlive always on: probe 5 s after last message, every 5 s, close after 45 s | [QNU-Y §3.6 p.46; FX5 §2.1 p.28] |
| iQ-R | Existence confirmation: KeepAlive (TCP) / PING (UDP) / none; start 600 s, interval 10 s, 3 resends defaults | [IQR-ETH §2.2 p.326; §2.3 p.396] |
| QJ71E71 / LJ71E71 | KeepAlive or PING, defaults OQ-27 | [Q-E71 §14.8 p.236; L-E71 p.194] |
| TCP retransmission | QnU: 0.3 ... 9.6 s then 19.2 s, 38.1 s total; FX5: 3, 6, ... 60 s, 573 s total | [QNU-Y §3.6 p.46; FX5 §2.1 p.28] |

DECISION: the service relies on the OS TCP stack answering PLC KeepAlive probes; no application-level keepalive is sent. If `HealthCheckInterval` > 0, the service sends 0101 at that interval to detect a dead PLC between AutoEvents.

## 7. Remote password

| Fact | Cite |
|---|---|
| 1630 unlock, 1631 lock; length + ASCII password; Q/L 4 chars, iQ-R/iQ-L 6-32 chars; FX5 parameter 6-32 single-byte chars | [SLMP §5.7 p.142-145; MC §11.3 p.179; FX5 §13.2 p.246] |
| Unlock when already unlocked: no change, password not checked (lock likewise) | [SLMP §5.7 p.143, 145] |
| Directly connected station only | [SLMP §5.7 p.143; MC §11.3 p.179] |
| While locked, every command gets C201H | [MC §11.3 p.179; IQR-ETH §3.5 p.458] |
| Lock must come from the device that unlocked (C204H) | [IQR-ETH §3.5 p.459] |
| TCP close before lock auto-locks; UDP unlock lasts until 10 min without communication | [QNU-Y §10.3 p.169; FX5 §13.2 p.248; MC §11.3 p.179] |
| iQ-R lockout: failures 1-5 no wait, 6th 1 min, 7th 5 min, 8th 15 min, 9th+ 60 min; reset on success (C810H-C816H) | [IQR-ETH §1.13 p.182; §3.5 p.462] |
| ASCII + locked: module cannot parse after the subcommand, returns C201H | [QNU-Y §5.1.4 p.64] |

DECISION: if a password is configured, unlock right after connect and on any C201H; lock before a graceful close (TCP). Never retry a failed unlock (§2). Password comes from the EdgeX secret store, never from device protocol properties in clear text.

## 8. Scan / END processing and timing

| Fact | Cite |
|---|---|
| The CPU serves requests during END processing; module forwards and returns | [SLMP §3.3 p.17] |
| In RUN, request handling extends scan time; split large accesses if control is affected | [SLMP §3.3 p.17] |
| Several external devices at once may wait several END cycles; remedies: COM instruction or 1-100 ms service processing time | [SLMP §3.3 p.17] |
| iQ-R service processing setting: default 10 % of scan (1-99 %), or time 0.1 ms (0.1-1000 ms), or count 1 (1-10); excess requests go to the next END; constant scan: one request per END | [IQR-CPU §6.2 p.75-78] |
| QnU "Specify service process execution counts" can add up to about 500 ms to scan | [QNU-Y §2 p.22] |

Consequences for the service (DECISION): response latency is bounded below by the PLC scan; AutoEvent intervals shorter than a few scans give no fresher data. The user guide states this and recommends one merged read per AutoEvent.

## 9. Consistency

| Fact | Status / cite |
|---|---|
| Read/Write Block on Universal QCPU/LCPU may be inconsistent unless "Specify service process execution counts" is selected | VERIFIED-MANUAL [SLMP §5.2 p.70, 74] |
| With "Execute END processing between programs" (iQ-R), values may be read mid-cycle | VERIFIED-MANUAL [IQR-CPU §6.2 p.77-78] |
| A single 0401 of several words is atomic w.r.t. the scan | OPEN, OQ-30 |
| Values from different requests come from possibly different scans | DECISION (stated as limitation) |
| Double-word access (0403/1402 dword points) is the documented way to access 32-bit values as a unit | VERIFIED-MANUAL [SLMP §5.2 p.55, 59] |

## 10. Write in RUN

| Family | Setting | Refusal code | Cite |
|---|---|---|---|
| iQ-R | "Enable/Disable Online Change": Disable All (SLMP) default | 3E code OQ-24 (1-byte 55H in fixed buffer comm) | [IQR-ETH §2.2 p.322-323; §3.8 p.472] |
| QnU / L built-in | "Enable online change (FTP, MC Protocol)" | 0055H | [QNU-X §5.1.1 p.52-53; QNU-Y §5.1.4 p.63] |
| QJ71E71 / LJ71E71 | "Enable Online Change" | not extracted | [Q-E71 p.87; L-E71 p.67] |
| FX5 | no Ethernet/SLMP write-in-RUN setting located; the only "disabled in RUN mode" code found (7167H) is in the serial 3C/4C NAK list | OQ-24 | [FX5 §47.2 p.852] |
| All | System protection on -> abnormal response; CPU write-protect from outside 4035H/4036H | | [SLMP §3.3 p.17; IQR-CPU §34.4 p.542] |
