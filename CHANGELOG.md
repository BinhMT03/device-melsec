# Changelog

## [Unreleased]

### Changed
- Go module path is now `github.com/BinhMT03/device-melsec` (was the SDK's `github.com/edgexfoundry/device-sdk-go/v4`), so the module can be fetched from its own repository. Code that imported the old path must change its imports.
- `SPDX-License-Identifier: Apache-2.0` header on every Go source under `melsec/`.

## device-melsec [1.0.0] - 2026-11-30

First release of the MELSEC device service.

### Features
- SLMP 3E/4E (binary and ASCII, TCP and UDP) for iQ-R, Q, L and iQ-F; MC protocol 1E for FX3 with FX3U-ENET-ADP.
- Value types Bool, Int16, Uint16, Int32, Uint32, Float32 (and their arrays) and String; bit-in-word, dword devices (LTN, LSTN, LCN, LZ), read merging (`MaxGap`), per-family point limits.
- REST and MessageBus (NATS or MQTT) commands, AutoEvents, OperatingState with health check, dial backoff, remote password (secret store).
- In-repo PLC simulator (`melsec-plcsim`), sample profiles/devices per family, Docker image, user guide.

### Fixes before release
- A device that was DOWN when the service restarted stayed DOWN after the PLC came back (`driver.Start` now registers devices loaded from core-metadata).
- `make build` failed without `GOTOOLCHAIN` set (`go.mod` now names `toolchain go1.27.4`).
- The attribution check now fails on a missing entry; 5 missing entries added.

### Known limits
- Only FX3U + FX3U-ENET-ADP is tested on a real PLC. iQ-R, Q, L and iQ-F are tested against the simulator only (NEEDS-HW-TEST, see `docs/testing.md` §6).
- A device that goes DOWN comes back UP only with `HealthCheckInterval` set, or with the SDK's `AllowedFails`/`DeviceDownTimeout`.
- No serial (C24), MELSEC-A, FX3U-ENET(-L), or routing to other stations through CPU built-in ports.

---

This service is built on the EdgeX Device SDK for Go 4.x; its history is at https://github.com/edgexfoundry/device-sdk-go/blob/main/CHANGELOG.md.
