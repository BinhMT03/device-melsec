# Spec 06 - Service requirements (baseline)

Requirements are numbered REQ-xx. "Trace" names the spec section the requirement comes from. Priority: M = must for v1, S = should for v1, L = later.

## 1. Functional requirements

| ID | Requirement | Pri | Trace |
|---|---|---|---|
| REQ-01 | Implement `interfaces.ProtocolDriver` in a new driver package; `main` calls `startup.Bootstrap` with service name `device-melsec`. | M | project goal |
| REQ-02 | Codec encodes/decodes 3E and 4E request, response and error-response frames in binary and ASCII exactly as spec/02 §2-4. | M | 02 §2-4 |
| REQ-03 | Codec computes request data length and validates response length; TCP reads are reassembled to `header + length`. | M | 02 §6 |
| REQ-04 | Device add fails with a clear error for unsupported family/frame combinations: 1E with any family other than `FX3` (REQ-38), `Frame` other than 1E with `Family=FX3`, serial, `Frame=4E` with `Family=iQ-F`, `Frame=4E` with `Family=Q` or `L` unless `Module` names a module documented to serve 4E, a `Module` value not listed for the family, 0002/0003 on Q/L/FX5. `Frame=4E` with `Family=iQ-R` is accepted and flagged NEEDS-HW-TEST (OQ-02). **DECISION (WI-01, approved by Owner 2026-11-25)**, see §2.1. | M | 01 §2-3; 03 §1; §2.1 |
| REQ-05 | Commands 0401 and 1401 in bit and word units with subcommands 0000/0001 (Q/L, FX5) and 0002/0003 (iQ-R). | M | 03 §2-3 |
| REQ-06 | Commands 0403 and 1402 (double-word points) for double-word devices LTN, LSTN, LCN, LZ. | M | 03 §2-3; 04 §5.1 |
| REQ-07 | Command 0101 after connect and as optional periodic health check; model name and code logged. | M | 03 §3; 05 §5-6 |
| REQ-08 | Commands 1630/1631 when a remote password is configured: unlock after connect and on C201H; lock before graceful TCP close; no automatic retry after a failed unlock. | M | 05 §7 |
| REQ-09 | Device code table, number bases and field widths per spec/04 §1-2, including Q/L 2-char vs iQ-R 4-char ASCII forms and SS/SC/SN aliasing. | M | 04 §1-2 |
| REQ-10 | Value types per spec/04 §5.1: Bool, Bool-in-word (read-only), Int16/Uint16, Int32/Uint32/Float32, String, and array forms. Int32/Uint32 on word devices use the REAL word order and are NEEDS-HW-TEST (OQ-22). Int64/Uint64/Float64 are priority S: rejected at profile validation until OQ-22 closes with an L3-vendor or L4 log. **DECISION (WI-02, approved by Owner 2026-11-25)**, spec/04 §3. | M (64-bit: S) | 04 §3, §5.1 |
| REQ-11 | Profile validation per spec/04 §5.3, run when a device is validated, added or updated and when a profile update reaches the driver (via `UpdateDevice`; the SDK gives no profile-add hook and cannot reject a profile update, WI-05 D-6); invalid resources are reported with resource name and reason. | M | 04 §5.3 |
| REQ-12 | Per-family point-limit table; reads over the limit are split; FX5 uses the lower of its two tables until OQ-04 closes. | M | 03 §4 |
| REQ-13 | Merge contiguous same-device word reads in one `HandleReadCommands` call (MaxGap configurable, default 0). | S | 04 §6 |
| REQ-14 | Error categories and actions per spec/05 §2; error text includes end code hex, command, subcommand and responding route. | M | 05 §2 |
| REQ-15 | One connection per device, lazily opened, serialised (one outstanding request), reconnect with exponential backoff 1-30 s. | M | 05 §4-5 |
| REQ-16 | Client timeout > monitoring timer; on 3E/TCP timeout close and reopen; on UDP timeout recreate the socket; 4E responses checked against the sent serial No. | M | 05 §3-4 |
| REQ-17 | Access route (network, station, module I/O, multidrop) configurable per device; defaults own station 00/FF/03FF/00. | M | 02 §2; 01 §3 |
| REQ-18 | Device OperatingState set DOWN after connect failure (no TCP connection, or no answer within `Timeout` on an open connection; WI-25) or remote-password failure and UP after a successful 0101 (or the next answered request after a no-answer DOWN), via `UpdateDeviceOperatingState`. A DOWN device is refused by the SDK until it is UP again, so recovery needs `HealthCheckInterval` > 0 or the SDK's `AllowedFails` + `DeviceDownTimeout`. | S | 05 §2, §5 |
| REQ-19 | `RemoveDevice` and service stop close connections (lock first when a password is used). | M | 05 §5, §7 |
| REQ-20 | Remote RUN/STOP/RESET, 0406/1406, 0801/0802, extension specification (U\G, J\), 1E frame beyond REQ-38 (ASCII code, commands other than 00H-03H, modules other than FX3U-ENET-ADP). | L | 01 §3; 03 §5 |
| REQ-38 | 1E frame, binary code, over TCP, for `Family=FX3` (FX3U-ENET-ADP): commands 00H/01H/02H/03H (batch read/write, bit and word units) with the FX3 per-command limits, 1E device codes, FX3 X/Y numbered in octal with the numeric value sent on the wire, D0-7999 and D8000+ never mixed in one request; 15H (read PLC model code) as the connect check in place of 0101 (OQ-50, resolved as open-questions C-18). Added by Owner scope decision 2026-11-26 (WI-21): the only L4 bench is an FX3U + FX3U-ENET-ADP that answers 1E only. | M | 02 §7; 03 §6; 04 §7 |
| REQ-21 | 4E request pipelining within the documented per-connection limit. | L | 05 §4 |

## 2. EdgeX integration

### 2.1 Device protocol properties - DECISION

Protocol name: `melsec`. All values are strings (EdgeX `ProtocolProperties`).

| Property | Default | Values | Trace |
|---|---|---|---|
| `Address` | - (required) | IPv4 / hostname | 01 §2 |
| `Port` | - (required) | PLC-configured port | 01 §2; guides |
| `Transport` | `tcp` | `tcp`, `udp` | 01 §3 |
| `Family` | - (required) | `iQ-R`, `Q`, `L`, `iQ-F`, `FX3` (REQ-38) | 01 §3 |
| `Frame` | `3E`; `1E` for `FX3` | `3E`, `4E`; `1E` (`FX3` only) | 01 §2-3; 02 §7 |
| `Module` | empty | `Family=Q`: `QnUDE` (QnUDE(H) built-in port), `QnUDV` (QnUDV/QnUDPV built-in port), `QJ71E71`; `Family=L`: `LCPU` (LnCPU built-in port), `LJ71E71`; must be empty for `iQ-R` and `iQ-F`. Required only for `Frame=4E` on Q/L. **DECISION (WI-01, approved by Owner 2026-11-25)** | 01 §2; §2.1 DECISION below |
| `DataCode` | `binary` | `binary`, `ascii` | 02 §1 |
| `Subcommand` | `iQ-R` -> `iqr` else `ql` | `ql` (0000/0001), `iqr` (0002/0003; iQ-R only) | 03 §1 |
| `NetworkNo` / `StationNo` / `ModuleIO` / `MultidropNo` | `0` / `255` / `0x03FF` / `0` | per spec/02 §2 | 02 §2 |
| `MonitoringTimer` | `16` (x 250 ms = 4 s); `0` for iQ-F | 0-65535 | 02 §5 |
| `Timeout` | `5000` ms | > MonitoringTimer x 250 | 05 §3 |
| `Retries` | `1` | 0-5 | 05 §2-3 |
| `RemotePasswordSecretName` | empty | name of a secret in the EdgeX secret store (key `password`) | 05 §7 |
| `HealthCheckInterval` | `0` (off) | duration, e.g. `30s` | 05 §6 |

`Family=FX3` (REQ-38) accepts only `Frame=1E`, `Transport=tcp`, `DataCode=binary`, and rejects `Subcommand`, `Module`, a non-default route property (`NetworkNo`, `StationNo`, `ModuleIO`, `MultidropNo`) and `RemotePasswordSecretName`: the ADP has no routing (PC No. FFH, spec/02 §7) and describes no remote password (OQ-26). **DECISION (WI-05 D-1, D-2, PO 2026-11-26)**.

Rationale: everything that differs between two PLCs on the same service is per device; the password never appears in metadata.

**DECISION (WI-01, approved by Owner 2026-11-25): module identification for REQ-04.**

Rule at device add (all citations from spec/01 §2 and the resolved conflicts C-3, C-4 in open-questions.md):

| Family | `Frame=3E` | `Frame=4E` |
|---|---|---|
| `iQ-F` | accepted | rejected: the FX5 SLMP server serves 3E/1E only [FX5 §2.1 p.27 (CPU built-in), p.29 (FX5-ENET); §6 p.100] |
| `Q` | accepted (`Module` optional) | accepted only with `Module=QJ71E71` (4E from function version D, serial 07082 [Q-E71 App. p.354]) or `Module=QnUDV` (4E if serial >= 18052 [QNU-X §5.1.3 p.59]); rejected with `QnUDE` (no 4E [QNU-X §5.1.3 p.59]) or empty `Module` |
| `L` | accepted (`Module` optional) | accepted only with `Module=LJ71E71` [L-E71 p.86]; rejected with `LCPU` (3E only [L-ETH p.40]) or empty `Module` |
| `iQ-R` | accepted | accepted, flagged NEEDS-HW-TEST: SLMP defers frame support to the module manuals [SLMP §2.2 p.10] and the manuals read do not list 4E per iQ-R module (OQ-02) |

The error names the property values and the reason, e.g. `melsec: Frame=4E not served by Family=L Module=LCPU (L CPU built-in port: 3E only)`.

Options considered:
- (a) a `Module` property, validated at device add (chosen, in the reduced form above).
- (b) no module-specific validation; send 4E and map the PLC's rejection to a clear error.
- (a, always required) `Module` mandatory for every Q/L device.

Rationale:
- (b) relies on undocumented behaviour. No manual read documents what a 3E-only port does with a 4E request. The nearest fact is QnU end code 0050H "bad command/response type in subheader" [QNU-Y §5.1.4 p.63], but the manuals read do not say that a 4E request to QnUDE(H) produces it, nor in which frame layout the error comes back (gap G-C in design/plc-simulator.md §7; the 4E error layout is OQ-07). For the L CPU built-in port, FX5 and iQ-R nothing is documented. The client could see an error, no response (a timeout, then reconnect with backoff per REQ-15) or a closed connection; only the first can be mapped to a clear error. The in-repo simulator's TCP close / UDP drop for this case (S-02) is a SIM-CHOICE, not PLC behaviour.
- The service cannot detect the module itself: 0101 returns the CPU model name and code [SLMP p.138-141], and nothing in that response identifies the Ethernet port (built-in or E71) the request entered.
- User burden stays low: `Frame` defaults to 3E, which every v1 module serves (spec/01 §3), so only Q/L users who opt into 4E have to set `Module`. Making it mandatory for all Q/L devices (a, always required) would add a property that has no effect on 3E.
- Residual, documented in the user guide: the service cannot check the serial-number and function-version conditions for `QnUDV` and `QJ71E71`; a module below them is in the undocumented case of (b). iQ-R 4E stays NEEDS-HW-TEST until OQ-02 closes (L4).

### 2.2 Driver configuration (custom section `MelsecCustom` in configuration.yaml) - DECISION

| Key | Default | Meaning |
|---|---|---|
| `MaxGap` | `0` | words allowed between merged reads (REQ-13) |
| `ReconnectBackoffMin` / `Max` | `1s` / `30s` | REQ-15 |

### 2.3 Resource attributes

As spec/04 §5.1 (`device`, `address`, `bit`, `length`). Scale/offset/mask/min/max use standard EdgeX resource properties handled by the SDK transformer.

### 2.4 AutoEvents

AutoEvents use the normal read path (`internal/autoevent` -> `HandleReadCommands`). Guidance for users (from spec/05 §8): one AutoEvent per device covering contiguous ranges; intervals well above the PLC scan time; `SendChangedReadingsOnly` to cut MessageBus traffic.

### 2.5 MessageBus / NATS

Readings and events are published by the SDK to the configured MessageBus. The pinned `go-mod-messaging/v4 v4.1.0-dev.39` accepts bus types `nats-core` and `nats-jetstream` (`messaging/factory.go`) only when built with the Go build tag `include_nats_messaging` (`internal/pkg/nats/client.go`; without it the factory returns an error); `make build` builds `device-melsec` with that tag (DEF-05). The EdgeX 4.0.1 core images on Docker Hub are built without it, so an all-NATS deployment needs core services built with the tag (`test/l3sys/run.sh`). The driver has no MessageBus-specific code; NATS is selected through the common `MessageBus` configuration. Commands arrive via REST or MessageBus request/reply; both reach `HandleReadCommands` / `HandleWriteCommands`.

## 3. Non-functional requirements

| ID | Requirement | Trace |
|---|---|---|
| REQ-30 | Every frame layout, code and limit in the code carries a comment citing the manual (`[SLMP §5.2 p.48]` style). | project rule |
| REQ-31 | Codec package has no I/O and no EdgeX imports; unit-testable in isolation; coverage of the codec >= 90 % lines. | test strategy |
| REQ-32 | Codec fuzz tests on response decoding (malformed length, truncated frames, unknown end codes) never panic. | 02 §6 |
| REQ-33 | One device must not block others: per-device connection and lock; a dead PLC costs at most `Timeout` per command. | 05 §5 |
| REQ-34 | No secrets in logs; remote password only from the secret store. | 05 §7 |
| REQ-35 | `make test` passes (unit, lint with gosec, vet, gofmt, attribution check); any new dependency added to Attribution.txt. | project rule |
| REQ-36 | Logs at DEBUG include the hex dump of sent/received frames (password bytes masked). | 05 §2 |
| REQ-37 | Docs: user guide (profiles, protocol properties, PLC setup), supported-device list generated from spec/01, references and licence/attribution. | project rule |

## 4. Test strategy

| Level | What | Evidence source | Closes OQs |
|---|---|---|---|
| L1 unit - codec | Encode/decode against the manuals' example frames: 3E/4E headers and subheaders [SLMP §4.1 p.19-25], 0401 bit/word/TN vectors and 1401 vectors (spec/03 §3), error responses [FX5 §37.1 p.578, 580], device numbers M1234/B1234 [SLMP §5.2 p.40], float/string word order [SLMP §5.2 p.42-44], 0101 response, 1630/1631, 1E vectors kept for v2. Table-driven, binary and ASCII. | manuals | none (proves our reading, not PLC behaviour) |
| L1 unit - driver | Attribute parsing, validation rules, limit splitting, merging, error categorisation, reconnect/backoff with a fake transport. | spec | none |
| L2 fake server | In-repo SLMP server built from this spec, used for connection handling, timeouts, 4E serial checks, UDP behaviour, concurrency. Cannot close protocol OQs. | spec | none |
| L3-vendor simulator | MELSOFT Mirror (SW1DND-LCS), the only Mitsubishi simulator found that accepts SLMP from an external client (OQ-40, resolved as open-questions C-17): only the CPU built-in Ethernet port of R04/R08/R16/R32/R120CPU and R08P/R16P/R32P/R120PCPU [MIRROR §11.1 p.238] (not RJ71EN71, R00-R02CPU, RnENCPU); TCP/UDP, 3E/4E, binary/ASCII, max 10 clients [MIRROR §11.2 p.239]; commands of [MIRROR §11.4 p.247-248]; no remote password [MIRROR App.1 p.258]. Project and SLMP port written with GX Works3 [MIRROR §11.3 p.240]. The GX Simulator3 and GX Simulator2 function lists contain no SLMP/MC server function [GXW3 App.11 p.1232-1318; GXW2 App.2 p.App-23 to App-53]. A Mirror log closes layout and device-memory questions only; end-code values, timing and connection handling seen only on Mirror stay NEEDS-HW-TEST (development-process §1.1). Everything outside the Mirror part (incl. RJ71EN71, R00-R02CPU, RnENCPU, Q, L, FX5) is L4. | vendor simulator | OQ-20, 41 (Mirror part); Mirror part of OQ-07, 12, 21, 22 |
| L4 hardware acceptance | Per family on a real CPU: iQ-R (built-in + RJ71EN71), Q (QnU built-in + QJ71E71), L, FX5 (built-in + FX5-ENET). Read/write every device group in spec/04 §4, every value type, limits at the boundary, write-in-RUN refused/allowed, remote password lock/unlock/lockout, cable pull and reconnect, connection limit, 24 h soak with AutoEvents over NATS. Logs attached to the test report. | real PLC | OQ-02, 04, 08, 09, 11, 13, 14, 15, 24, 30, 31, 32, 33, 34, 35 (08, 34 escalated by WI-04); the rest of OQ-07, 12, 21, 22 outside the Mirror part (escalated by WI-04); FX3 bench (REQ-38, WI-24): OQ-26 (write-in-RUN part), 48, 49 |
| DOC | Manual reading tasks. | manuals | OQ-01, 03, 05, 06, 10, 16-19, 23, 25-29, 36, 38, 39 |

Test bench status (2026-11-26, Owner statement): one L4 bench, FX3U CPU + FX3U-ENET-ADP at 10.1.1.5, TCP port 5000, answering 1E binary only (3E binary, 4E binary and 3E ASCII requests get the 1E replies `D0 50`, `D4 50`, `B5 50` = end code 50H; probe log `docs/test-reports/logs/2026-11-26-fx3-1e-probe.txt`, L4 report docs/test-reports/2026-11-26-wi-22-24-fx3-1e.md; corrected by SA WI-21 review 2026-11-26). This bench is L4 evidence for `Family=FX3` (REQ-38) only; no L4 bench for iQ-R, Q, L or FX5. Mirror needs a Windows 11 Pro/Enterprise or Windows Server 2022/2025 host [MIRROR §2.1 p.11] and a licence or the trial (5 modules or fewer, 1 h per simulation) [MIRROR §3.4 p.26]; whether such a host and a Mirror installation exist is unknown pending an Owner statement, so L3-vendor is not run. L2 is the in-repo simulator (design/plc-simulator.md); it proves agreement with our reading of the manuals only and closes no OQ. L3 is reported as **not run**; L4 is run for `Family=FX3` only (report above) and **not run** for every other family. Features whose behaviour depends on hardware (every NEEDS-HW-TEST item and every HW-owned OQ) are labelled NEEDS-HW-TEST in test reports and release notes until an L4 log exists.

Rules:
- A test that cannot run (no hardware) is reported as not run, never as passed (project rule).
- When an OQ closes, the spec is updated with the citation or the test log reference, and the OQ row is moved to "Resolved".
