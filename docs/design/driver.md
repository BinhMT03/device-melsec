# Design - EdgeX driver `device-melsec` (client, driver, service binary)

Status: design for implementation, 2026-11-26, accepted by PO (decisions §8). Author: Solution Architect. Work item: WI-05. Inputs: spec/01-06, [plc-simulator.md](plc-simulator.md), [mc1e-codec.md](mc1e-codec.md), open-questions.md, development-process.md, backlog.md WI-06..WI-15, SDK `pkg/interfaces/protocoldriver.go`, `pkg/models/commandrequest.go`, `pkg/models/commandvalue.go`. Covers REQ-01, 03, 04, 09-19, 33, 34, 36 and REQ-38 (`Frame=1E`, `Family=FX3`), and the driver side of REQ-05, 06, 07, 08.

Labels: **DECISION (SA, pending PO)** (all accepted, §8) = interim choice made here, not in the specs, with the OQ or gap it depends on; everything else restates a spec section. Protocol facts are not repeated here; each row names the spec section that cites the manual.

## 0. Scope

- In: an SDK-free client package that speaks 3E/4E (via `melsec/slmp`) and 1E (via `melsec/mc1e`); the `ProtocolDriver`; the `device-melsec` binary; L1/L2 tests; the driver-level FX3 L4 suite.
- Out (REQ-20, REQ-21 and §7): discovery, async readings, 4E pipelining, remote operations, 1E beyond REQ-38.
- What the tests prove is unchanged (development-process §1.1): L2 against `melsec/plcsim` proves agreement with our reading of the manuals; only the FX3 bench (L4) shows PLC behaviour, for `Family=FX3` only.

## 1. Package layout - DECISION

```
melsec/client/           package client - SDK-free: stdlib + melsec/slmp + melsec/mc1e only
driver/                  package driver - the only package that imports the SDK (pkg/interfaces, pkg/models, core-contracts)
cmd/device-melsec/       main.go, res/configuration.yaml, res/{devices,profiles}/.gitkeep, Attribution.txt
```

- `melsec/client` follows plc-simulator.md §1: nothing under `melsec/` imports `pkg/`, `internal/` or an EdgeX module, so `melsec/` can be split out (P-07). Unlike the codecs it uses `net` and `time`.
- `driver/` and `cmd/device-melsec/` mirror `example/driver` and `example/cmd/device-simple`. `main` calls `startup.Bootstrap("device-melsec", device.Version, driver.New())` (REQ-01).
- No new module dependency: `go.mod` is unchanged, so `cmd/device-melsec/Attribution.txt` starts as a copy of the device-simple one.

## 2. Client (`melsec/client`)

### 2.1 Types

```go
type Frame uint8      // F3E, F4E, F1E
type Transport uint8  // TCP, UDP
type Family uint8     // IQR, Q, L, FX5 (3E/4E), FX3 (1E)

type Config struct {
    Addr        string            // host:port
    Transport   Transport
    Frame       Frame
    Family      Family
    Code        slmp.DataCode     // F1E: Binary only
    Style       slmp.Style        // F1E: unused
    Route       slmp.Route        // F1E: unused (PC No. is mc1e.OwnPC)
    Timer       uint16            // monitoring timer, x 250 ms (spec/02 §5)
    Timeout     time.Duration     // per attempt, covers dial + session + request (§2.4)
    Retries     int               // 0-5 (spec/06 §2.1)
    BackoffMin, BackoffMax time.Duration // MelsecCustom (spec/06 §2.2)
    Password    func() (string, error) // nil = no remote password; called on every unlock, never logged (REQ-34)
    HealthCheck time.Duration     // 0 = off (spec/05 §6)
    Log         Logger            // Debugf/Infof/Warnf/Errorf; the SDK LoggingClient satisfies it
    OnState     func(up bool, err error) // reachability transitions, §2.6
    Dial        func(network, addr string, timeout time.Duration) (net.Conn, error) // nil = net.DialTimeout; L1 fakes
}

type Ref struct{ Sym string; No uint32 } // device symbol and numeric device number (already converted from its base)
type Model struct{ Name string; Code uint16 } // 0101: name + code; 15H: Name "", Code = model byte
```

### 2.2 Operations

```go
func New(cfg Config) *Client                      // no I/O; connects lazily
func (c *Client) ReadBits(r Ref, n int) ([]bool, error)       // 0401 bit units / 00H
func (c *Client) ReadWords(r Ref, n int) ([]uint16, error)    // 0401 word units / 01H (bit device: 16 points per word)
func (c *Client) ReadDWord(r Ref) (uint32, error)             // 0403, one dword point (LTN, LSTN, LCN, LZ); 3E/4E only
func (c *Client) WriteBits(r Ref, v []bool) error             // 1401 bit units / 02H
func (c *Client) WriteWords(r Ref, v []uint16) error          // 1401 word units / 03H
func (c *Client) WriteDWord(r Ref, v uint32) error            // 1402 dword point; 3E/4E only
func (c *Client) Identify() (Model, error)                    // 0101 / 15H (§2.6)
func (c *Client) Close(lock bool) error                       // lock first if lock && unlocked (REQ-19), then close

func LookupDevice(f Frame, sym string) (Device, bool)         // Device{Sym, Kind: Bit|Word|DWord, Base: 8|10|16, IQROnly}
func ParseRef(f Frame, sym, addr string) (Ref, error)         // address in the device's base (§3.3)
func Check(cfg Config, op OpKind, r Ref, n int) error         // codec limits and request rules, used by validation
func MaxPoints(cfg Config, op OpKind, r Ref) int              // per-request limit, used by merging
func Merge(reads []Span, maxGap int, max func(Span) int) []Batch // REQ-13 planner (§3.4)
```

`n` is the wire point count: words for word units, bits for bit units, and for FX3 CN200-CN255 two points per counter (mc1e `Request.Points`, spec/04 §7.4). One call is one request: a call over the limit fails with a `Check` error; nothing is split inside the client (§3.4).

### 2.3 Protocol interface - DECISION

The two codecs differ in framing, routing, end codes and limits (mc1e-codec.md §1), so the client hides them behind one unexported interface with two implementations; everything else (locking, deadlines, reconnect, retries, trace) is shared.

```go
type proto interface {
    encode(o *op) ([]byte, error)              // slmpProto stamps the 4E serial into o
    minPrefix() int                            // slmp.PrefixLen(frame, code) / 2 for 1E
    respLen(o *op, prefix []byte) (int, error) // slmp.MessageLen / mc1e.ResponseLen (REQ-03, spec/02 §6-7)
    decode(o *op, b []byte) error              // result into o; *EndError; errStale on a 4E serial mismatch
    check(op OpKind, r Ref, n int) error       // slmp.LimitsFor (spec/03 §4) / mc1e.MaxPoints + mc1e.Check (spec/03 §6, spec/04 §7.4)
    maxPoints(op OpKind, r Ref) int
}
```

`slmpProto` serves 3E and 4E, binary and ASCII (frame and code are fields); `mc1eProto` serves 1E binary. Ops that do not exist on a codec (dword ops on 1E) return a `Check` error. Skipped: a generic codec registry or a third implementation; adding one means adding one type.

### 2.4 Connection model (REQ-15, 16, 33; spec/05 §3-5)

| Rule | Behaviour | Source |
|---|---|---|
| One connection per client, one client per EdgeX device | `Client` holds one `net.Conn` and a mutex; every operation takes the mutex, so one request is outstanding at a time for every frame | spec/05 §4-5 DECISION; spec/02 §7 half-duplex for 1E |
| Lazy open | first operation dials; `AddDevice` triggers the first operation (§3.1) | spec/05 §5 |
| Attempt deadline | one deadline = `Timeout` per attempt, set before dial and shared by dial, session (§2.6) and request; a dead PLC therefore costs at most `Timeout` per command | REQ-33; DECISION (SA, pending PO), gap G-7 |
| TCP reassembly | read `minPrefix()`, then `respLen`, then the rest; the codec checks the length | REQ-03; spec/02 §6-7 |
| UDP | one datagram per message; a datagram whose length is not `respLen` is dropped and reading continues until the deadline | spec/05 §3 |
| 4E serial | incremented per request; a response with another serial is discarded and reading continues (late answer to an earlier timed-out request) | REQ-16; spec/05 §4 |
| Timeout, 3E/TCP and 1E/TCP | close the connection; the next attempt reopens | spec/05 §3 DECISION; 1E has no serial (spec/02 §7) |
| Timeout, 4E/TCP | keep the connection; the late response is dropped by serial | spec/05 §3 |
| Timeout, UDP | close and re-create the socket | spec/05 §3 |
| Dial failure | backoff: next dial allowed at now + b, b doubles from `BackoffMin` to `BackoffMax`, reset after a successful session; operations before that instant fail at once with `ErrBackoff`; never gives up | REQ-15; spec/05 §5 |
| Transport error inside a command | the command fails; no resend within the command (the next command reconnects) | DECISION (SA, pending PO): keeps the REQ-33 bound; spec/05 §5a step 4 allows a resend but does not require it |
| Trace | at DEBUG, every sent and received frame as hex; for 1630/1631 every byte after the subcommand is replaced by `**` | REQ-36; spec/05 §2 |

### 2.5 Errors and categories (REQ-14; spec/05 §2)

```go
type EndError struct {           // non-zero end code
    Frame    Frame
    End      uint16              // 3E/4E end code, or the 1E end code byte
    Abnormal byte                // 1E only, after 5BH
    Cmd, Sub uint16              // request command/subcommand (1E: Cmd = command byte)
    Route    slmp.Route          // responding route from the error information area, else the sent route
    Sent     bool                // true when Route is the sent route (error area absent)
}
type TransportError struct{ Op string; Err error } // dial, write, read, timeout, ErrBackoff
type Category uint8 // Request, WriteRefused, Transient, PLCTimeout, Routing, Locked, PasswordFailure, Transport, Unknown
func Classify(err error) Category
```

- `Classify` transcribes the category table of spec/05 §2 (3E/4E codes) and its 1E paragraph (50H, 54H, 56H, 57H, 58H, 5BH/10H, 5BH/18H request; 5BH/11H transient; 60H PLC timeout). Codes not listed are `Unknown`.
- Text: `melsec: end code C056H (request error) cmd=0401 sub=0000 station=00/FF/03FF/00` and `melsec: 1E end code 5BH abnormal 11H (transient) cmd=01H` (spec/05 §2 DECISION). With `Sent`, the route is suffixed `(sent)` (gap G-8). `WriteRefused` adds `see guides/plc-setup.md`.
- Actions in the client's attempt loop:

| Category | Client action | Driver effect |
|---|---|---|
| Transient | retry up to `Retries`, waiting `BackoffMin` doubled per retry | command fails if still failing |
| PLCTimeout | retry once if `Retries` >= 1; on a second C05EH/60H log a hint to raise `MonitoringTimer` | as above |
| Locked (C201H) | unlock (§2.6), then retry the command once | |
| PasswordFailure | no retry; `OnState(false, err)` | DOWN (REQ-18) |
| Transport | §2.4 | DOWN on a dial failure, and on a timeout or broken connection after a successful dial (§2.6, D-11) |
| Request, WriteRefused, Routing, Unknown | fail, no retry | error names resource (§3.4) |

Retry waits are outside the REQ-33 bound, which concerns a dead PLC; a PLC that answers with a busy code is not dead (gap G-6).

### 2.6 Session: identify, remote password, health check (REQ-07, 08, 18, 34; spec/05 §5-7)

After every successful dial, under the same attempt deadline:
1. If `Password != nil` (3E/4E only): fetch it, check its length for the family (Q/L 4 chars, iQ-R and FX5 6-32; spec/05 §7) and send 1630. A length mismatch or a password-failure code -> `OnState(false, err)`, connection closed, no retry (spec/05 §2, §7).
2. `Identify`: 0101 on 3E/4E; 15H on 1E (`mc1e.Request{Cmd: ReadModel, PC: OwnPC, Timer}`), response code F3H expected, any other code logged as a warning (C-18). Log `model=<name> code=<hex>` at INFO. Success -> `OnState(true, nil)`.
3. An end code on identify is logged as a warning, the connection is kept and the state is unchanged. **DECISION (SA, pending PO)**, gap G-12: REQ-18 does not say what an unsupported 0101 means.

`OnState(false, err)` is also called on a dial failure, and on any transport failure (timeout, closed or broken connection) after a successful dial: a PLC that accepts the connection but does not answer is DOWN (D-11, WI-25). The next answered exchange calls `OnState(true, nil)`; an end code is an answer and changes nothing (D-5). The SDK refuses commands to a DOWN device (`internal/application/command.go`), so a DOWN device returns to UP only through `HealthCheckInterval` > 0 or the SDK's `Device.AllowedFails` + `Device.DeviceDownTimeout`; this already held for dial failures. Lock (1631) is sent by `Close(true)` before a graceful close, TCP and UDP (spec/05 §5a step 5). If `HealthCheck > 0`, a goroutine per client calls `Identify` at that interval through the normal mutex (spec/05 §6).

## 3. Driver (`driver/`)

### 3.1 `ProtocolDriver` mapping

| Method | Behaviour | WI |
|---|---|---|
| `Initialize` | keep sdk and logger; `LoadCustomConfig(&cfg, "MelsecCustom")`; validate MaxGap >= 0, 0 < BackoffMin <= BackoffMax | WI-07 |
| `Start` / `Discover` | no-op / return "discovery not supported" | WI-07 |
| `ValidateDevice` | parse protocols (§3.2); if the profile is in the SDK cache, validate every resource for the device's family (§3.3) | WI-08 (+ WI-09 for resources) |
| `AddDevice` | parse + validate as above (profile is now cached: `internal/application/callback.go` loads it before calling the driver); register a client; unless AdminState is LOCKED, start `Identify` in a goroutine (spec/05 §5 "on AddDevice ... send 0101") | WI-08 |
| `HandleReadCommands` / `HandleWriteCommands` | §3.4 / §3.5; a device not yet registered is registered from `protocols` | WI-10 / WI-11 |
| `UpdateDevice` | re-parse; if the client config changed: `Close(true)` and replace; re-validate the profile (also the path for profile updates, `callback.go UpdateProfile`) | WI-14 |
| `RemoveDevice` / `Stop(force)` | `Close(true)` / `Close(!force)` for every client (REQ-19) | WI-14 |

A device that fails validation stays registered as invalid: every command to it fails with the stored reason. The SDK offers no hook to reject a profile update (gap G-4).

### 3.2 Protocol properties (REQ-04, REQ-17; spec/06 §2.1)

Protocol name `melsec`; each value is read with `fmt.Sprint` and parsed (provisioning YAML may yield numbers). `Family` values: `iQ-R`, `Q`, `L`, `iQ-F`, and `FX3` (REQ-38; gap G-1). `Frame` values `3E`, `4E`, `1E`.

| Check (error names property, value and reason; format of spec/06 §2.1) | Source |
|---|---|
| `Address`, `Port` (1-65535), `Family` required | spec/06 §2.1 |
| `Frame=1E` with `Family` other than `FX3`; `Family=FX3` with `Frame` other than `1E` | REQ-04 |
| `Frame` default: `1E` for `Family=FX3`, else `3E`. **DECISION (SA, pending PO)**, gap G-1 | spec/06 §2.1 says `3E` for all |
| `Frame=4E`: `iQ-F` rejected; `Q` only with `Module` `QJ71E71` or `QnUDV`; `L` only with `LJ71E71`; `iQ-R` accepted with a WARN log `NEEDS-HW-TEST (OQ-02)` | REQ-04; spec/06 §2.1 WI-01 table |
| `Module` not in the family's list, or non-empty for `iQ-R`, `iQ-F`, `FX3` | spec/06 §2.1 |
| `Subcommand=iqr` unless `Family=iQ-R`; default `iqr` for iQ-R, else `ql` | REQ-04; spec/03 §1 |
| `Transport` in `tcp`, `udp`; `DataCode` in `binary`, `ascii` | spec/06 §2.1 |
| `Family=FX3`: `Transport=udp`, `DataCode=ascii`, any `Subcommand`, a non-default route property or a `RemotePasswordSecretName` rejected. **DECISION (SA, pending PO)**, gap G-2 | REQ-38 scope (TCP, binary); spec/02 §7 (no route, PC No. FFH); OQ-26 (no password) |
| `NetworkNo`, `StationNo`, `MultidropNo` 0-255; `ModuleIO` 0-0xFFFF (`strconv.ParseUint(s, 0, 16)`, so `0x03FF` and `1023` both parse); defaults 0/255/0x03FF/0 | REQ-17; spec/02 §2 |
| `MonitoringTimer` 0-65535; default 0 for `iQ-F`, else 16 (FX3 included) | spec/02 §5 |
| `Timeout` ms; default 5000; must be > `MonitoringTimer` x 250 ms when the timer is non-zero | spec/05 §3 |
| `Retries` 0-5, default 1; `HealthCheckInterval` a Go duration, `0` = off | spec/06 §2.1 |
| `RemotePasswordSecretName`: the driver builds `Password` as `sdk.SecretProvider().GetSecret(name, "password")`; the name may be logged, the value never | REQ-34; spec/05 §7 |

### 3.3 Resource attributes and validation (REQ-09, 10, 11; spec/04 §5, §7)

`attributes.go` reads `device`, `address`, `bit`, `length` (spec/04 §5.1) from `DeviceResource.Attributes` / `CommandRequest.Attributes` and returns a `point{Ref, Device, ValueType, Bit, Length, ReadWrite}`. Address base: `ParseRef` uses the device's base from the codec table (hex/dec for 3E/4E, octal X/Y for 1E via `mc1e.ParseAddress`), except ZR, which is decimal (D-10; the slmp table marks ZR hexadecimal, gap G-10, OQ-41).

`validate.go` runs every rule of spec/04 §5.3 and §7.4 for one family; family-independent and family-dependent rules run together because a profile has no family (spec/04 §5.3 "Where the family rules run"). The wire-level part goes through `client.Check`, so limits and 1E request rules come from the codecs, not a second table.

| Rule | Where |
|---|---|
| unknown `device`; device not in the family (spec/04 §4 table, transcribed in `validate.go`; FX3: spec/04 §7.1 list) | validate.go |
| `IQROnly` device without `Subcommand=iqr`; LTS/LTC/LSTS/LSTC; LCS/LCC/LCN/LZ on iQ-F (OQ-15); X/Y on iQ-F (WI-19) | validate.go |
| `address` not valid in the base (`X18` rejected on FX3) | `client.ParseRef` |
| `bit` rules; Bool on word device without `bit`; Bool+`bit` with `readWrite` W/RW (read-only in v1) | validate.go |
| value type vs device (spec/04 §5.1 mapping); Int64/Uint64/Float64 (+Array) rejected (WI-02); String/array without `length` | validate.go |
| ZR with `DataCode=ascii` (OQ-41); write to S or to a device excluded for 1401/1402 | validate.go |
| word-unit access to a bit device with a head not a multiple of 16 (WI-03, OQ-21) | validate.go (3E/4E); `mc1e.Check` (1E) |
| FX3: segment spans, CN200+ even points and Int32/Uint32 type, bit commands on word devices | `client.Check` -> `mc1e.Check` |
| FX3: M8000-M8511 / D8000-D8511 resources not R | validate.go |
| resource points over the per-request limit (spec/03 §4.3, §6) | `client.Check` |

Errors read `melsec: resource <name>: <reason>`; device-level errors also name the device.

### 3.4 Read path (REQ-05, 06, 10, 12, 13)

| Resource | Client call | Decode (spec/04 §3, §5.1, §7.3) |
|---|---|---|
| Bool / BoolArray on a bit device | `ReadBits(ref, 1 or length)` | |
| Bool + `bit` on a word device | `ReadWords(ref, 1)` | bit `bit` of the word |
| Int16/Uint16 (+Array) | `ReadWords(ref, n)` | two's complement for Int16 |
| Int32/Uint32/Float32 (+Array) on a word device; FX3 CN200+ | `ReadWords(ref, 2n)` | low word in the lower device number (Int32/Uint32: NEEDS-HW-TEST, OQ-22) |
| Int32/Uint32 on LTN/LSTN/LCN/LZ | `ReadDWord(ref)` | |
| String | `ReadWords(ref, length)` | 2 chars per word, low byte first, trailing NULs trimmed |

- Validation guarantees every single resource fits one request, so without merging nothing is split (spec/03 §4.3). Splitting happens only for merged spans (WI-15) and REQ-12's "split" is implemented there (gap G-11).
- Merging (WI-15): word-unit reads of the same device symbol whose ranges are within `MaxGap` words are given to `client.Merge`, which splits at `MaxPoints`; bit-unit and dword reads are never merged; FX3 spans never cross a segment (spec/04 §6, §7.4). `MaxGap=0` merges only contiguous ranges (spec/06 §2.2).
- The first error fails the whole call, wrapped with the resource name; the SDK has no partial result.

### 3.5 Write path (REQ-05, 06, 10)

One client call per parameter, in order, no merging: Bool/BoolArray -> `WriteBits`; 16/32-bit and Float32 -> `WriteWords` (same word order as §3.4); dword devices -> `WriteDWord`; String -> NUL-padded to `length` words, longer values rejected. Array parameters must have exactly `length` elements. On an error the message lists the parameters already written. Write-refused codes map to `WriteRefused` (§2.5); the iQ-R/FX5 code is OQ-24 (NEEDS-HW-TEST).

### 3.6 OperatingState (REQ-18)

`state.go` implements `OnState`: it calls `sdk.UpdateDeviceOperatingState(name, UP|DOWN)` only when the value differs from the last one sent for that device (first event always sent), synchronously; transitions are rare. Errors from the SDK call are logged, not returned.

### 3.7 Custom configuration (spec/06 §2.2)

`MelsecCustom: {MaxGap: 0, ReconnectBackoffMin: 1s, ReconnectBackoffMax: 30s}` in `res/configuration.yaml`, loaded once at `Initialize`; changes take effect after a restart (no `Writable` section; skipped, §7).

## 4. REQ coverage

| REQ | Section | WI |
|---|---|---|
| REQ-01 | §1, §3.1 | WI-07 |
| REQ-03, 15, 16, 33, 36 | §2.4 | WI-06 (REQ-33 timing proven in WI-14) |
| REQ-04, 17 | §3.2 | WI-08 |
| REQ-09, 10, 11 | §3.3 | WI-09 |
| REQ-05, 06, 10, 12 | §3.4-3.5 | WI-10, WI-11 |
| REQ-13 | §3.4 | WI-15 |
| REQ-14; REQ-18 DOWN on dial failure | §2.5, §3.6 | WI-12 |
| REQ-07, 08, 34; REQ-18 UP and password failure | §2.6, §3.2 | WI-13 |
| REQ-19 | §3.1 | WI-14 |
| REQ-38 | §2.3 (`mc1eProto`), §2.6 (15H), §3.2-3.4 | WI-06, 08, 09, 10, 11, 13 |

## 5. Test plan

Conventions: L1 tests use a fake `Config.Dial` (`net.Pipe` scripted peer) or pure functions; L2 tests are named `TestL2*`, start `plcsim` in-process on `127.0.0.1:0` (TCP, and UDP for 3E/4E presets) and drive the real client or driver; the driver uses `pkg/interfaces/mocks.DeviceServiceSDK`. Presets per run: `iqr` (3E and 4E, binary and ASCII), `q`, `l`, `fx5` (3E), `fx3` (1E). Fault injection via `Options.OnRequest` / `OnRequest1E` (`Delay`, `Drop`, `Close`, `Raw`, `EndCode`, `Abnormal`). Every L2 result is reported as L2 only.

| WI | L1 | L2 |
|---|---|---|
| WI-06 | reassembly from 1-byte chunks; 4E stale serial skipped; UDP wrong-length datagram dropped; backoff sequence 1, 2, 4 ... 30 s with a fake clock and `ErrBackoff` fast-fail; trace masks 1630 bytes; attempt deadline covers dial + request | each preset: read/write bits and words round trip; `Drop` -> timeout, reconnect for 3E/1E, same connection for 4E (late `Delay` answer dropped by serial); UDP socket re-created; `Raw` garbage -> error, no panic |
| WI-07 | `Driver` satisfies `ProtocolDriver`; `Initialize` with a mock SDK loads `MelsecCustom`, rejects BackoffMin > BackoffMax | - (service start against EdgeX core is L3-sys evidence in the test report) |
| WI-08 | table test: one row per §3.2 line and per REQ-04 rejection, incl. FX3 rows and defaults | - |
| WI-09 | table test: one row per spec/04 §5.3 and §7.4 rule; iQ-F device + X profile; profile update adding X to a bound iQ-F device (`UpdateDevice` returns the error, command then fails) | - |
| WI-10 | decode table per value type (incl. Int16 sign, Float32 0.75 = 0000H/3F40H, String trim) | per preset and value type: value preloaded in the sim, `HandleReadCommands` result; a resource of exactly the limit passes, limit + 1 rejected at validation |
| WI-11 | encode table per value type; String too long; array length mismatch | per preset and value type: write, read back via `sim.Words/Bits`; `SetRun` refusal -> WriteRefused text |
| WI-12 | `Classify` per code in spec/05 §2 incl. 1E; error text format; state dedupe | `EndCode` per category -> retries counted in `sim.Log()`; `Abnormal 11H` retried, 57H not; dial to a closed port -> one DOWN |
| WI-13 | password length per family; no password bytes in trace or error text | sim with `Password`: unlock after connect, C201H -> unlock + one retry, wrong password -> DOWN and exactly one 1630 in `sim.Log()`; lock before close; 0101 / 15H -> UP; health check ticks; test output grepped for the password: 0 hits |
| WI-14 | - | two devices, one pointing at a dropping sim: commands to the live one finish while the dead one waits, dead one fails within `Timeout` + 10 % (REQ-33); `RemoveDevice` and `Stop` send 1631 then close |
| WI-15 | merge/split tables: gap 0 / MaxGap, limit boundary, FX3 segments, bit and dword reads not merged | merged and unmerged reads return equal values on every preset; request count in `sim.Log()` |

**L4 (FX3 bench only), `driver/l4fx3_test.go`**, modelled on `melsec/internal/l4fx3`: every test skips unless `MELSEC_L4_FX3_ADDR` is set. Read tests: connect + 15H (expect F3H, UP via mock SDK), one resource per FX3 device group through `HandleReadCommands`. Write tests run only with `MELSEC_L4_FX3_WRITE`, and only on addresses inside both that variable and the Owner-approved D7000-D7099 / M7000-M7099; the original is read first and restored in `t.Cleanup`; a Y resource fails the test before any I/O. Reconnect test: close the connection from the client side, next read succeeds after backoff. One connection at a time with 1 s pauses (OQ-48). Not run = reported not run.

## 7. Skipped flexibility (named, not built)

Discovery and async readings (`Discover` no-op, no `AsyncValuesChannel` use); 4E pipelining (REQ-21); merging of bit-unit, dword or write requests; hot reload of `MelsecCustom`; per-model device-range tables (spec/04 §4 DECISION); FX3S/FX3G model selection (C-18 (b)); one shared connection for several EdgeX devices on the same PLC (spec/05 §5: each uses a slot); caching parsed attributes (parsing is per call, cheap); a client fuzz target (framing reuses the fuzzed `slmp.MessageLen` / `mc1e.ResponseLen`); metrics.

## 8. DECISIONs (accepted by PO 2026-11-26, review)

| ID | Decision | Depends on |
|---|---|---|
| D-1 | `Frame` defaults to `1E` when `Family=FX3` | gap G-1 |
| D-2 | `Family=FX3` rejects `Transport=udp`, `DataCode=ascii`, `Subcommand`, non-default route, `RemotePasswordSecretName` | gap G-2; OQ-26 |
| D-3 | One attempt deadline (`Timeout`) covers dial + unlock + identify + request; transport errors are not resent within a command | gap G-7; REQ-33 |
| D-4 | Transient retries wait `ReconnectBackoffMin`, doubled per retry; C05EH/60H retry counts against `Retries` | gap G-6 |
| D-5 | Identify (0101/15H) end code: warning, connection kept, OperatingState unchanged | gap G-12 |
| D-6 | A device whose profile fails validation (incl. after a profile update) stays registered; its commands fail with the reason | gap G-4 |
| D-7 | `AddDevice` starts connect + identify asynchronously (not LOCKED devices) | gap G-5 |
| D-8 | Password length checked per family before 1630; mismatch = password failure without sending | spec/05 §7 |
| D-9 | Coverage target >= 80 % for `melsec/client` and `driver` | REQ-31 covers codecs only |
| D-11 | A transport failure after a successful dial (PLC accepts TCP but does not answer) reports DOWN; the next answered exchange reports UP (WI-25, SA decision, PO accepted 2026-11-27) | REQ-18; WI-16 PO review finding 4 |
| D-10 | ZR `address` is parsed as decimal (as GX Works shows it, spec/04 §5.1), not with the slmp `Hex` flag; binary sends the numeric value | gap G-10; OQ-41 (NEEDS-HW-TEST) |

## 9. Spec gaps and contradictions found

| ID | Where | Finding |
|---|---|---|
| G-1 (fixed in spec/06 §2.1 by the PO review) | spec/06 §2.1 (`Family`, `Frame` rows) vs REQ-04, REQ-38, spec/01 §3 | `Family` values omit `FX3`, `Frame` omits `1E`, and `Frame` defaults to `3E` for every family, so a `Family=FX3` device without `Frame` is rejected by REQ-04 itself. Interim D-1. |
| G-2 (fixed in spec/06 §2.1) | spec/06 §2.1 | No statement which properties apply to `Frame=1E` (Transport, DataCode, Subcommand, route, Module, password, MonitoringTimer). Interim D-2; MonitoringTimer default 16 per spec/02 §5. |
| G-3 (fixed in spec/03 §6) | spec/03 §6, last paragraph | 16H is "not in v1" and then "Used as the FX3 connect check in v1 (OQ-50 resolved, C-18)"; C-18 and spec/05 §5 name 15H. The sentence after the 16H description looks misplaced. |
| G-4 (spec/04 §5.3 and REQ-11 reworded to D-6) | spec/04 §5.3 "a profile update that would make a bound device fail is rejected"; REQ-11 "run on profile add/update" | The SDK has no profile validation hook: profile add events are not delivered to the driver, and `internal/application/callback.go UpdateProfile` stores the profile in the cache before calling `driver.UpdateDevice`, whose error is only logged. Rejection is impossible; interim D-6. Also unverified in this repo: whether core-metadata calls `validate/device` on device update. |
| G-5 | spec/05 §5 | "opened lazily on first command" and "on `AddDevice` ... send 0101" conflict. Interim D-7. |
| G-6 | spec/05 §2 (Busy row), §3 | "Retry with backoff" has no backoff values; "Timeout at PLC: retry once" vs `Retries` "for transient categories only" is ambiguous. Interim D-4. |
| G-7 | REQ-33, spec/05 §3 | "a dead PLC costs at most `Timeout` per command" is not reconciled with dial + unlock + 0101 + request after a reconnect, each a round trip. Interim D-3. |
| G-8 | spec/05 §2 error text | "always with the responding route", but the error information area can be absent (`slmp.DecodeResponse` doc: "its absence is not an error"). Design prints the sent route marked `(sent)`. |
| G-9 | spec/05 §5a step 4 vs §3 DECISION | Manual "resend after the monitoring-timer time" vs the DECISION to close/reopen; the spec does not say whether the command is resent. Interim D-3 (not resent). |
| G-10 | spec/04 §5.1 vs `melsec/slmp/device.go:75` | ZR `address` is decimal in the profile, but the codec table flags ZR hexadecimal (`Hex: true`, OQ-41). Binary carries the numeric value, so the attribute base matters: the driver parses ZR as decimal and must not use the `Hex` flag for ZR. |
| G-11 | backlog WI-10 ("per-family limit splitting") vs spec/03 §4.3 | A single resource over the limit is rejected at validation, so splitting arises only for merged reads (WI-15). WI-10 keeps the limit-boundary tests; the split itself is in `client.Merge`. |
| G-12 | REQ-18, spec/05 §5 | Not stated what happens when 0101 (or 15H) returns an end code although the PLC answers. Interim D-5. |
| G-13 | spec/06 §2.1 | `Timeout > MonitoringTimer x 250` is vacuous for `MonitoringTimer=0` (default on iQ-F, wait forever); no rule bounds `Timeout` then. Design accepts any positive `Timeout`. |
