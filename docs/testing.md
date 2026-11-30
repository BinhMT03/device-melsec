# Testing

This page describes how `device-melsec` is tested: the test levels, what each level proves, how to run it, and the results for release 1.0.0.

**Ground rule:** a test that could not run is reported as *not run*, never as passed. Passing against the in-repo simulator shows that the client and the simulator agree with *our reading* of the Mitsubishi manuals. It does not show how a real PLC behaves.

## 1. Test levels

| Level | What runs | What it proves | Command |
|---|---|---|---|
| L1 unit | Codecs (`melsec/slmp`, `melsec/mc1e`), client, driver, with byte vectors transcribed from the manuals | Frames, device codes, addressing, data types, end codes and limits match the cited manual pages | `make unittest` |
| L1 fuzz | 11 fuzz targets on the decoders, address parsers and the simulator core | No panic, and every decoded value is consistent with its input | `make fuzz-smoke` (10 s per target; `FUZZTIME=60s make fuzz-smoke` for longer runs) |
| L2 simulator | Black-box tests over real TCP/UDP sockets against `melsec/plcsim`: one test per simulator rule (S-01 to S-41), fault injection, concurrency, the client and driver end to end | The client, driver and simulator work together, including timeouts, retries, reconnects, remote password and OperatingState | part of `make unittest` |
| L3-sys | EdgeX 4.0.1 core (keeper, metadata, NATS) in Docker, the service binary and 5 simulators, one per family; loads the shipped samples | Device registration, REST read/write, MessageBus request/reply on NATS, AutoEvents, and isolation of a dead device | `test/l3sys/run.sh [logdir]` |
| L4 hardware | Env-gated suites in `melsec/internal/l4fx3` and `driver/l4fx3_test.go` against a real FX3U + FX3U-ENET-ADP | How a real FX3 behaves: device ranges, limits, end codes, write and read back | see §4 |

Static checks run with `make test`: golangci-lint (gosec enabled, config `.golangci.yml`), `go vet`, the gofmt check, and `bin/test-attribution-txt.sh`, which prints `missing` for any Go module absent from `cmd/device-melsec/Attribution.txt`.

## 2. Test inventory

| Package | Test and fuzz functions | Focus |
|---|---|---|
| `melsec/slmp` | 24 | 3E/4E binary and ASCII codec, device table, command bodies, per-family point limits, manual vectors |
| `melsec/mc1e` | 21 | 1E codec (commands 00H-03H, 15H), FX3 device table and limits, manual vectors, decoding of the FX3U bench observations |
| `melsec/plcsim` | 19 | Simulator presets `iqr`, `q`, `l`, `fx5`, `fx3`; memory model |
| `melsec/client` | 53 | Transport, session (identify, health check, remote password), retries by error category, read merging, L2 runs against the simulator |
| `melsec/internal/blackbox` | 59 | One test per simulator rule over sockets, fault injection, concurrency, `FuzzSimHandle`, `FuzzSimHandle1E` |
| `driver` | 73 | Protocol properties, attribute validation, read/write value conversion, OperatingState, lifecycle (add/update/remove/start), L2 against the simulator |
| `melsec/internal/l4fx3`, `driver/l4fx3_test.go` | 6 + 7 | Real FX3U bench, skipped unless `MELSEC_L4_FX3_ADDR` is set |
| `test/l3sys` | 5 | System test with EdgeX core on NATS (build tag `include_nats_messaging`, gated by `MELSEC_L3SYS=1`, run by `run.sh`) |
| `internal/`, `pkg/` | EdgeX SDK tests | The device-sdk-go core the service is built on |

## 3. Functional test description

What a release must show, and where it is tested:

| Function | Expected behaviour | Tested at |
|---|---|---|
| Protocol properties | An invalid combination (for example `Family=FX3` with `Frame=3E`, or a missing `Address`) is rejected when the device is added, with a message naming the property | L1 driver |
| Profile attributes | `device`, `address`, `bit` and `length` are checked against the family's device table and point limits. A failing resource is reported, and its commands fail with the reason | L1, L2 driver |
| Read | Each value type is decoded per the manual: word order, bit packing, `String`, and dword devices. Contiguous word reads are merged up to `MaxGap` | L1, L2, L3-sys, L4 (FX3) |
| Write | Values are encoded as the inverse of read, one PLC request per resource, and read back unchanged | L2, L3-sys, L4 (FX3, D7000-D7099 and M7000-M7099 only) |
| Errors | A PLC end code is reported in hex with the command name. Busy and PLC-timeout end codes are retried `Retries` times; transport errors are not resent | L1, L2 |
| OperatingState | DOWN on a failed dial, no answer within `Timeout`, or a refused password; UP after a successful model read. A device loaded from core-metadata at start is identified again (fix in 1.0.0) | L2, L3-sys |
| Dead device isolation | One unreachable PLC does not delay commands to the other devices | L2, L3-sys |
| Remote password | Unlock after connect, lock before close; a refused password is not retried; the password never appears in logs | L1, L2 (simulator); not run on a PLC |
| MessageBus / NATS | Command request/reply and events on the `edgex/...` topics | L3-sys |
| AutoEvents | Periodic reads publish events, including on-change events | L3-sys |
| Simulator rules | Each documented PLC rule S-01 to S-41 (see [design/plc-simulator.md](design/plc-simulator.md) and [design/mc1e-codec.md](design/mc1e-codec.md)) has one black-box test | L2 |

## 4. Running the tests

```bash
make test                       # L1 + L2 + static checks
make fuzz-smoke                 # L1 fuzz
test/l3sys/run.sh /tmp/l3logs   # L3-sys; L3SYS_NATS_PORT=14222 if host port 4222 is in use
```

L3-sys needs Docker and two NATS-enabled EdgeX core images. The header of [`test/l3sys/run.sh`](../test/l3sys/run.sh) shows how to build them once. The simulators listen on `127.0.0.1:15000-15004`, so those ports must be free.

To run L4 on a real FX3U with FX3U-ENET-ADP, use a bench PLC with no machine attached:

```bash
MELSEC_L4_FX3_ADDR=<plc-ip>:5000 go test -count=1 -v ./melsec/internal/l4fx3/ ./driver/ -run L4
# writes only with an explicit, approved range; never put Y (physical outputs) in it
MELSEC_L4_FX3_ADDR=<plc-ip>:5000 MELSEC_L4_FX3_WRITE=D7000-D7099,M7000-M7099 go test -count=1 -v ./melsec/internal/l4fx3/ ./driver/ -run L4
```

The same suites can run against the simulator by starting `go run ./melsec/cmd/melsec-plcsim -profile fx3 -tcp 127.0.0.1:15000` and setting `MELSEC_L4_FX3_ADDR=127.0.0.1:15000`.

Run the PLC simulator on its own for manual tests:

```bash
go run ./melsec/cmd/melsec-plcsim -profile iqr -tcp 127.0.0.1:5000 -udp 127.0.0.1:5000 -v
```

Other flags: `-profile q|l|fx5|fx3`, `-code ascii`, `-frames 3E,4E`, `-password`, `-run`, and `-config file.json` for overrides and preloaded memory. Behaviour that Mitsubishi does not document is marked `SIM-CHOICE` in the simulator code; it is not PLC behaviour.

## 5. Results for release 1.0.0

| Level | Run | Result |
|---|---|---|
| `make test` (L1 + L2 + lint, vet, gofmt, attribution) | 2026-11-30, on the release tree | pass: golangci-lint 0 issues, 0 `missing` attribution lines. Coverage: slmp 99.8 %, mc1e 98.9 %, plcsim 96.9 %, client 96.1 %, driver 91.6 % |
| `make fuzz-smoke` | 2026-11-30, on the release tree | 11/11 targets pass, 10 s each, no failure found |
| L3-sys | 2026-11-30, before the `driver.Start` fix in 1.0.0 | 5/5 pass: REST, MessageBus on NATS, AutoEvent, dead-device isolation, all 5 samples UP. **Not re-run on the final release tree.** The fix is covered by the L2 test `TestL2StartIdentifiesCachedDevices` |
| Against a user's EdgeX 4.0.2 stack (MQTT) | 2026-11-30, by hand | all 5 sample devices UP; read, write and read through core-command work; the Docker image registers with core-metadata |
| L4 FX3U + FX3U-ENET-ADP | 2026-11-26, read and write inside D7000-D7099 / M7000-M7099 | pass: device ranges, limits, end-code rules, unsupported commands, model read, write and read back. The connection-limit test is skipped. **Not re-run on the release tree**, because the bench PLC was paused |
| L4 for iQ-R, Q, L, iQ-F | | **not run**: no hardware available |

## 6. Not verified

- iQ-R, Q, L and iQ-F have **not been run on a real PLC**. They were tested only against the in-repo simulator (L2, L3-sys). Items marked `NEEDS-HW-TEST` in [spec/](spec/) still have to be confirmed on hardware. Examples are 4E on iQ-R, the Int32/Uint32 word order, X/Y on iQ-F, and connection limits.
- The remote password has not been run on a PLC.
- Neither the Mitsubishi vendor simulators (GX Simulator, MELSOFT Mirror) nor arm64 builds were tested.
- core-command was checked by hand once, against a user's EdgeX 4.0.2 stack. It is not part of an automated test.
