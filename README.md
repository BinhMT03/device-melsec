# Device MELSEC Go

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE) ![Version](https://img.shields.io/badge/version-1.0.0-green.svg) ![EdgeX](https://img.shields.io/badge/EdgeX-4.x-orange.svg)

## Overview

`device-melsec` is an [EdgeX Foundry](https://www.edgexfoundry.org) 4.x device service for Mitsubishi Electric PLCs over Ethernet. It speaks the MELSEC communication protocol (MC protocol, 1E frame) and SLMP (3E/4E frames). PLC devices such as `D`, `M`, `X`, `Y`, `W`, `ZR` and `LZ` become EdgeX device resources. You can read and write them through the device service REST API, through core-command, and through the EdgeX MessageBus (NATS or MQTT), and schedule reads with AutoEvents.

| Family | PLCs / Ethernet modules | Frames | Data code, transport | Tested on a real PLC |
|---|---|---|---|---|
| `iQ-R` | CPU built-in port, RJ71EN71, RnENCPU | 3E, 4E | binary/ASCII, TCP/UDP | no, simulator only |
| `Q` | QnUDE(H), QnUDV/QnUDPV, QJ71E71-100/-B5/-B2 | 3E; 4E on QJ71E71 and QnUDV | binary/ASCII, TCP/UDP | no, simulator only |
| `L` | LnCPU built-in port, LJ71E71-100 | 3E; 4E on LJ71E71 | binary/ASCII, TCP/UDP | no, simulator only |
| `iQ-F` | FX5U/FX5UC/FX5UJ/FX5S, FX5-ENET | 3E | binary/ASCII, TCP/UDP | no, simulator only |
| `FX3` | FX3S/3G/3GC/3U/3UC with FX3U-ENET-ADP | 1E | binary, TCP | **yes**: FX3U + FX3U-ENET-ADP |

Features:

- Read and write bit, word and double-word devices with the types `Bool`, `Int16`, `Uint16`, `Int32`, `Uint32`, `Float32` and their arrays, plus `String`.
- Read single bits of word devices.
- Merge contiguous reads into one request (`MaxGap`).
- Check per-family point limits before anything is sent.
- One connection per device, with a timeout, retries, dial backoff and an optional health check that keeps the EdgeX OperatingState (UP/DOWN) current.
- Unlock the PLC with a remote password taken from the EdgeX secret store.
- Includes a PLC simulator (`melsec-plcsim`) and sample profiles and devices for each family, so you can try the service without hardware.

## Prerequisites

- Go 1.27 (`go.mod` pins the `go1.27.4` toolchain, which Go downloads automatically).
- GNU make, and Docker for the image.
- A running EdgeX 4.x stack: core-keeper, core-metadata and a MessageBus broker (MQTT or NATS). core-command is optional.

## Build Instructions

1. Clone the repository:

   ```bash
   git clone <repository-url> device-melsec
   cd device-melsec
   ```

2. Build the service binary `cmd/device-melsec/device-melsec`:

   ```bash
   make build
   ```

3. Run it from `cmd/device-melsec`, because it reads `./res`:

   ```bash
   cd cmd/device-melsec
   EDGEX_SECURITY_SECRET_STORE=false ./device-melsec -cp=keeper.http://localhost:59890 --registry
   ```

### Build with NATS Messaging

`make build` already compiles with the Go build tag `include_nats_messaging`, so the binary supports both MQTT and NATS. To use NATS, set `MESSAGEBUS_TYPE=nats-core` (or `nats-jetstream`), `MESSAGEBUS_HOST` and `MESSAGEBUS_PORT=4222`. The EdgeX core images on Docker Hub are built without NATS. To run the whole stack on NATS, build the core services with the same tag, as described in [`test/l3sys/run.sh`](test/l3sys/run.sh).

## Docker

```bash
make docker      # image device-melsec:1.0.0 and device-melsec:latest
docker run -d --name edgex-device-melsec --network edgex_edgex-network -p 127.0.0.1:59998:59998 \
  -e SERVICE_HOST=edgex-device-melsec -e EDGEX_SECURITY_SECRET_STORE=false device-melsec:1.0.0
```

By default the image connects to core-keeper at `edgex-core-keeper:59890`. The sample profiles and devices are in `/samples` inside the image.

## Quick try with the simulator

```bash
go run ./melsec/cmd/melsec-plcsim -profile iqr -tcp 127.0.0.1:15001 -v
```

In a second terminal, run the binary with the samples. The `sample-iqr` device points at `127.0.0.1:15001`; the other sample devices stay DOWN unless you start their simulators too, on the ports set in [`samples/devices/melsec-samples.yaml`](cmd/device-melsec/samples/devices/melsec-samples.yaml).

```bash
cd cmd/device-melsec
EDGEX_SECURITY_SECRET_STORE=false DEVICE_PROFILESDIR=$PWD/samples/profiles DEVICE_DEVICESDIR=$PWD/samples/devices \
  ./device-melsec -cp=keeper.http://localhost:59890 --registry
curl http://localhost:59998/api/v3/device/name/sample-iqr/Speed
```

## Packaging

```bash
make dist
```

`make dist` writes these files to `dist/`:

| File | Content |
|---|---|
| `device-melsec-1.0.0-linux-<arch>.tar.gz` | binary, `res/`, `samples/`, docs, LICENSE, Attribution.txt |
| `device-melsec-1.0.0-src.tar.gz` | complete source tree |
| `device-melsec-1.0.0-docker.tar.gz` | Docker image, loaded with `docker load -i` |
| `SHA256SUMS` | checksums, checked with `sha256sum -c SHA256SUMS` |

## Testing

```bash
make test         # unit and simulator tests (-race), lint, vet, gofmt, attribution check
make fuzz-smoke   # 11 fuzz targets, 10 s each
test/l3sys/run.sh # system test: EdgeX core on NATS, the service and 5 simulated PLCs (needs Docker)
```

[docs/testing.md](docs/testing.md) describes the test levels, what each one proves and the results for 1.0.0.

## Documentation

- [User guide](docs/guides/user-guide.md): configuration, protocol properties, profile attributes, commands, MessageBus, OperatingState, remote password.
- [PLC setup](docs/guides/plc-setup.md): what to configure on the PLC side for each family.
- [Testing](docs/testing.md): test levels, how to run them, and results.
- [Protocol specification](docs/spec/) and [design](docs/design/): frames, commands, device codes, error handling, and the simulator rules.
- [References](docs/references.md): the official Mitsubishi Electric manuals that the protocol facts come from.
- [CHANGELOG](CHANGELOG.md).

## Community

- EdgeX Foundry: https://www.edgexfoundry.org
- EdgeX documentation: https://docs.edgexfoundry.org

## License

[Apache-2.0](LICENSE). This service is built on the EdgeX Foundry [Device SDK for Go](https://github.com/edgexfoundry/device-sdk-go) (Apache-2.0). Third-party modules and their licences are listed in [`cmd/device-melsec/Attribution.txt`](cmd/device-melsec/Attribution.txt).

MELSEC, iQ-R, iQ-F, GX Works and related names are trademarks of Mitsubishi Electric Corporation. This project is not affiliated with or endorsed by Mitsubishi Electric.
