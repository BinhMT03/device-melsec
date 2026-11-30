# device-melsec user guide

`device-melsec` is an EdgeX Foundry 4.x device service for Mitsubishi Electric PLCs over Ethernet, using the MELSEC communication protocol (MC protocol) and SLMP. It reads and writes PLC devices (D, M, X, ...) as EdgeX device resources, over REST, the EdgeX MessageBus (NATS or MQTT), and AutoEvents.

This guide is for people who deploy the service and write device profiles. The detailed protocol rules are in [spec/](../spec/); this guide links to them instead of repeating every rule.

## 1. Supported PLCs

| `Family` | PLCs / Ethernet modules | Frames | Data code, transport | Tested on hardware |
|---|---|---|---|---|
| `iQ-R` | CPU built-in port, RJ71EN71, RnENCPU | 3E, 4E (4E NEEDS-HW-TEST, OQ-02) | binary/ASCII, TCP/UDP | no |
| `Q` | QnUDE(H), QnUDV/QnUDPV built-in port, QJ71E71-100/-B5/-B2 | 3E; 4E on QJ71E71 and QnUDV only (`Module` property) | binary/ASCII, TCP/UDP | no |
| `L` | LnCPU built-in port, LJ71E71-100 | 3E; 4E on LJ71E71 only | binary/ASCII, TCP/UDP | no |
| `iQ-F` | FX5U/FX5UC/FX5UJ/FX5S built-in port, FX5-ENET | 3E | binary/ASCII, TCP/UDP | no |
| `FX3` | FX3S/3G/3GC/3U/3UC with FX3U-ENET-ADP | 1E (commands 00H-03H) | binary, TCP | **yes**: FX3U + FX3U-ENET-ADP |

Only the FX3 family has been run against a real PLC. The other families are tested against the in-repo simulator and are **not verified on hardware**. Details, connection limits and port ranges per module: [spec/01](../spec/01-supported-plcs.md). Not supported: serial (C24, 1C-4C), MELSEC-A, FX3U-ENET/-ENET-L, 1E on anything except `FX3`, other-station routing on CPU built-in ports.

PLC-side setup (enable the MC protocol/SLMP port, data code, write in RUN): [plc-setup.md](plc-setup.md).

## 2. Build and run

```bash
make build                           # builds cmd/device-melsec/device-melsec with NATS support
cd cmd/device-melsec && ./device-melsec -cp=keeper.http://localhost:59890 --registry
```

- The service needs EdgeX 4.x core services: core-metadata, plus a config provider/registry (core-keeper) unless configuration is given with `-cc`/`-cf`, and a MessageBus broker.
- Configuration: [`cmd/device-melsec/res/configuration.yaml`](../../cmd/device-melsec/res/configuration.yaml). Service port 59998. EdgeX environment overrides apply (`SERVICE_HOST`, `MESSAGEBUS_TYPE`, `DEVICE_PROFILESDIR`, ...).
- Driver settings (`MelsecCustom`, read once at start): `MaxGap` (merge contiguous word reads up to this many unused words between them; 0 = only adjacent ranges), `ReconnectBackoffMin` / `ReconnectBackoffMax` (dial backoff, 1 s to 30 s by default). See [spec/06 §2.2](../spec/06-service-requirements.md).
- Profiles and devices in `res/profiles` and `res/devices` are loaded at start; the shipped directories are empty. Samples are in [`cmd/device-melsec/samples`](../../cmd/device-melsec/samples) (§5).

## 3. Devices: protocol properties

Each EdgeX device is one connection to one PLC. Properties go under the protocol name `melsec`:

```yaml
protocols:
  melsec: { Address: 192.168.3.39, Port: "5000", Family: iQ-R, Frame: 3E, Transport: tcp, DataCode: binary }
```

| Property | Default | Notes |
|---|---|---|
| `Address`, `Port` | required | PLC IP/host and the port opened for MC protocol/SLMP on the PLC |
| `Family` | required | `iQ-R`, `Q`, `L`, `iQ-F`, `FX3` |
| `Frame` | `3E` (`1E` for `FX3`) | `4E` needs a module that serves it; on Q/L set `Module` |
| `Module` | empty | Q: `QnUDE`, `QnUDV`, `QJ71E71`; L: `LCPU`, `LJ71E71`; empty for other families |
| `Transport`, `DataCode` | `tcp`, `binary` | must match the PLC's setting; a mismatch gives no answer |
| `Subcommand` | `iqr` on iQ-R, else `ql` | `iqr` is needed for iQ-R-only devices (LTN, LZ, RD, ...) |
| `NetworkNo`, `StationNo`, `ModuleIO`, `MultidropNo` | 0, 255, 0x03FF, 0 | own station; other stations only through Ethernet modules (not tested) |
| `MonitoringTimer` | 16 (x 250 ms); 0 on iQ-F | PLC-side wait time |
| `Timeout` | 5000 ms | client-side limit per command (dial + session + request); must exceed `MonitoringTimer` x 250 ms |
| `Retries` | 1 | for busy/PLC-timeout end codes only; transport errors are not resent |
| `HealthCheckInterval` | 0 (off) | e.g. `30s`; reads the PLC model periodically. **Recommended**, see §7 |
| `RemotePasswordSecretName` | empty | secret with key `password` in the EdgeX secret store (§8); not for `FX3` |

`FX3` devices accept only `Frame=1E`, `Transport=tcp`, `DataCode=binary`, and no `Module`, `Subcommand`, route or password. An invalid combination is rejected when the device is added, with a message naming the property and the reason. Full rules: [spec/06 §2.1](../spec/06-service-requirements.md).

## 4. Device profiles: resource attributes

Each device resource names one PLC point:

| Attribute | Required | Meaning |
|---|---|---|
| `device` | yes | device symbol as in GX Works: `D`, `M`, `X`, `Y`, `W`, `B`, `R`, `ZR`, `TN`, `CN`, `LTN`, `LZ`, ... |
| `address` | yes | head device number in the device's own base, as GX Works shows it: decimal for D/M, hexadecimal for X/Y/W/B on iQ-R/Q/L (`"1F"`), **octal** for X/Y on FX3 (`"17"`) |
| `bit` | no | 0-15, a bit of a word device; valueType `Bool`, read-only |
| `length` | String, arrays | String: number of words (2 characters per word); arrays: number of elements |

| valueType | Devices |
|---|---|
| `Bool`, `BoolArray` | bit devices (M, X, Y, B, ...); `Bool` + `bit` on a word device |
| `Int16`, `Uint16` (+Array) | word devices; or 16 points of a bit device whose head is a multiple of 16 |
| `Int32`, `Uint32`, `Float32` (+Array) | 2 words, low word at the lower address (Int32/Uint32 word order NEEDS-HW-TEST, OQ-22); double-word devices LTN, LSTN, LCN, LZ; FX3 CN200 and up |
| `String` | word devices, with `length` |

Not in v1: `Int64`, `Uint64`, `Float64` (rejected), writing a `bit` of a word, X/Y on `iQ-F` (rejected until OQ-11 closes on hardware), ZR with `DataCode=ascii`, LCN/LZ on iQ-F. Scale, offset, mask, units, min/max use the standard EdgeX resource properties. Each resource must fit in one request (per-family point limits). Contiguous word reads in one command are merged up to `MaxGap`. Profile rules per family are checked when a device is bound to the profile; a device that fails keeps existing, and its commands fail with the reason. Full rules: [spec/04 §5](../spec/04-devices-and-addressing.md) (§7 for FX3).

## 5. Samples

[`cmd/device-melsec/samples`](../../cmd/device-melsec/samples) has one profile per family (`melsec-iqr-sample`, `melsec-ql-sample` for Q and L, `melsec-fx5-sample`, `melsec-fx3-sample`) and one device per family in `devices/melsec-samples.yaml`. They show 3E and 4E, binary TCP and ASCII UDP, Float32, String, bit-in-word, hexadecimal and octal X addresses, a dword `LZ` and the 32-bit FX3 counter `CN200`.

The sample devices point at the in-repo simulator on `127.0.0.1` (ports 15000-15004). For a real PLC, copy a profile and device into `res/`, set `Address`, `Port` and the properties your PLC uses, and change the addresses to points of your PLC program. Try them with the simulator first:

```bash
go run ./melsec/cmd/melsec-plcsim -profile iqr -tcp 127.0.0.1:15001
```

`test/l3sys/run.sh` loads all samples with EdgeX core and checks that each device comes UP and answers every readable resource.

## 6. Commands and messaging

REST (device service API, port 59998):

```bash
curl http://localhost:59998/api/v3/device/name/sample-iqr/Speed
curl -X PUT -H 'Content-Type: application/json' -d '{"Speed":"1200"}' \
  http://localhost:59998/api/v3/device/name/sample-iqr/Speed
curl http://localhost:59998/api/v3/device/name/sample-iqr/Process      # several resources, one event
```

Float values are returned in EdgeX e-notation (`1.5e+00`).

Through core-command the same commands are at `http://<core-command>:59882/api/v3/device/name/<device>/<command>` (not tested in this project).

MessageBus (topics with the default `BaseTopicPrefix` `edgex`):

| Purpose | Topic |
|---|---|
| Command request | `edgex/device/command/request/device-melsec/<device>/<command>/<get\|set>` |
| Command reply | `edgex/response/device-melsec/<requestId>` |
| Events (AutoEvents, readings) | `edgex/events/device/device-melsec/<profile>/<device>/<source>` |

**NATS.** `make build` compiles the service with the Go build tag `include_nats_messaging`; without it only MQTT works. Select NATS with `MESSAGEBUS_TYPE=nats-core` (or `nats-jetstream`), `MESSAGEBUS_PROTOCOL=tcp`, `MESSAGEBUS_HOST`, `MESSAGEBUS_PORT=4222`. The EdgeX 4.0.1 core images on Docker Hub are built **without** NATS. To run a whole EdgeX system on NATS, build core images with the tag, as `test/l3sys/run.sh` describes in its header. With MQTT (the EdgeX default), no rebuild is needed.

AutoEvents are standard EdgeX `autoEvents` on the device (see the `sample-iqr` device: `Process` every 10 s, on change).

## 7. OperatingState, timeouts and recovery

- A device goes **DOWN** when the dial fails, when the PLC accepts the connection but does not answer within `Timeout`, or when the remote password is refused. It goes **UP** after a successful model read (0101 / 15H) or the next answered request.
- One unreachable PLC does not block other devices; each device has its own connection, and a command to a dead PLC fails after at most `Timeout`.
- **The EdgeX SDK refuses commands to a DOWN device.** A DOWN device returns to UP only if `HealthCheckInterval` is set on the device (recommended, e.g. `30s`), or if the service's `Device.AllowedFails` and `Device.DeviceDownTimeout` are set (SDK retry). With neither, a device that went DOWN stays DOWN.
- Errors name the device, resource and cause, e.g. a PLC end code in hex with the command. End codes and the actions taken: [spec/05](../spec/05-errors-and-behaviour.md). Set `Writable.LogLevel: DEBUG` to log every frame in hex; password bytes are masked.

## 8. Remote password (iQ-R, Q, L, iQ-F)

Store the password in the EdgeX secret store under a name, with key `password`, and set `RemotePasswordSecretName` to that name. In insecure mode, put it under `Writable.InsecureSecrets`. The service unlocks after each connect and locks before closing. A refused password marks the device DOWN and is not retried automatically, because PLCs lock the port after repeated failures. Lengths: Q/L 4 characters, iQ-R and FX5 6-32. The password is never logged.

## 9. Test evidence

The test levels, how to run them and the 1.0.0 results are in [testing.md](../testing.md). L1 covers unit and fuzz tests, L2 runs against the in-repo simulator, L3-sys runs with EdgeX core on NATS, and L4 runs on an FX3U bench only. Simulator results do not show how a real PLC behaves. Items marked `NEEDS-HW-TEST` or `OQ-xx` in the specification still have to be confirmed on hardware.

## 10. References, licence and attribution

- Protocol facts come from official Mitsubishi Electric manuals, listed with manual numbers and download links in [references.md](../references.md). The manuals are not redistributed with this project; download them from the links in references.md.
- MELSEC, iQ-R, iQ-F, GX Works and SLMP-related product names are trademarks of Mitsubishi Electric Corporation. This project is not affiliated with Mitsubishi Electric.
- The service is built on the EdgeX Foundry Device SDK for Go and is licensed under Apache-2.0 ([LICENSE](../../LICENSE)). Third-party Go modules and their licences are listed in [`cmd/device-melsec/Attribution.txt`](../../cmd/device-melsec/Attribution.txt).
