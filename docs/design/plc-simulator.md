# Design - MELSEC codec and PLC simulator (test bench L2)

Status: design for implementation, 2026-11-23. Author: Solution Architect. Inputs: spec/01-06, open-questions.md, reviews/po-review-2026-11-23.md.

## 0. Context and limits of this step

- Owner decision 2026-11-23: no real PLC is available. We build an in-repo SLMP simulator (test level L2, spec/06 §4). Real-PLC tests (L4) come later.
- **What the simulator proves:** that our client and our simulator agree with *our reading* of the manuals. It cannot close any OQ and cannot show PLC behaviour. A test that passes against the simulator is reported as "passes L2", never as "works on PLC X".
- **Defence against a shared misreading:** the codec is tested against the byte examples printed in the manuals (§4.1). The simulator reuses the codec, so those vectors are the only independent evidence in this step.
- Labels: `DECISION` = our design choice. `SIM-CHOICE` = simulator behaviour the manuals do not document; it is **not** PLC behaviour and is tied to an OQ or listed as a spec gap (§7).

## 1. Package layout - DECISION

All MELSEC code lives under one top-level directory of this module so it can later move to its own repo with `git mv` and an import-path rewrite. Nothing under `melsec/` imports `internal/`, `pkg/` or any EdgeX module; the future driver imports `melsec/`, never the reverse.

```
melsec/
  slmp/                      package slmp    - pure codec (REQ-31): stdlib only, no net/os/time imports
    frame.go                 Frame, DataCode, Route, Header, Request, Response, sniff/length helpers
    device.go                device-code table (spec/04 §1), DeviceRef, encode/parse of device fields
    body.go                  command bodies 0401/1401/0403/1402/0101/1630/1631
    values.go                bit/word/dword packing for response and write data
    limits.go                Family, Style, per-family point limits (spec/03 §4)
    endcode.go               EndCode constants (only codes cited in spec/05) and error kinds
    *_test.go, testdata/fuzz/
  plcsim/                    package plcsim  - simulator: profiles, memory, request handling, TCP/UDP servers
    profile.go memory.go handle.go server.go fault.go
  cmd/melsec-plcsim/main.go  standalone simulator binary
  internal/blackbox/         test-only package (only *_test.go): simulator rule tests + client<->sim integration
```

- Import path: `github.com/edgexfoundry/device-sdk-go/v4/melsec/slmp` (changes on split-out; nothing else does).
- Stdlib only. `go.mod` and `Attribution.txt` do not change (the attribution check is driven by go.mod).
- No Dockerfile in this step (non-goal).

## 2. Codec API (`melsec/slmp`)

### 2.1 Frame types

```go
type Frame uint8    // Frame3E, Frame4E                                   [SLMP §4.1 p.19]
type DataCode uint8 // Binary, ASCII                                      [SLMP §4.1 p.19-25]
type Style uint8    // StyleQL (subcommands 0000/0001), StyleIQR (0002/0003) [SLMP §5.2 p.36]

type Route struct {                 // spec/02 §2 fields 2-5
    Network   uint8  // 00H own                                          [SLMP §4.1 p.20]
    Station   uint8  // FFH own
    ModuleIO  uint16 // 03FFH own                                        [SLMP §4.1 p.21-22]
    Multidrop uint8  // 00H                                              [SLMP §4.1 p.23]
}
var OwnStation = Route{0x00, 0xFF, 0x03FF, 0x00}

type Header struct {
    Frame  Frame
    Code   DataCode
    Serial uint16 // 4E only; echoed in the response                     [SLMP §4.2 p.27]
    Route  Route
}

type Request struct {
    Header
    Timer      uint16 // monitoring timer, x 250 ms, 0 = unlimited           [SLMP §4.1 p.25]
    Command    uint16
    Subcommand uint16
    Data       []byte // request data, already in the wire data code
}

type Response struct {
    Header
    EndCode uint16    // 0 = success                                     [SLMP §4.2 p.29]
    Data    []byte    // response data (wire form) when EndCode == 0
    Err     *ErrInfo  // set when EndCode != 0 and the length allows (spec/02 §4 DECISION)
}

type ErrInfo struct {                    // spec/02 §4 fields a-g
    Route      Route
    Command    uint16
    Subcommand uint16
    Extra      []byte // field g, "when defined by command"; may be empty
}
```

### 2.2 Frame functions

| Function | Side | Rule (cite) |
|---|---|---|
| `Sniff(b []byte) (f Frame, c DataCode, resp bool, err error)` | both | needs 2 bytes binary / 4 chars ASCII: `50 00`, `54 00`, `D0 00`, `D4 00` vs `5000`/`5400`/`D000`/`D400` [SLMP §4.1 p.19; §4.2 p.27] |
| `PrefixLen(f Frame, c DataCode) int` | both | bytes up to and including the length field: 3E bin 9, 4E bin 13, ASCII x2 (spec/02 §2 offset table) |
| `MessageLen(prefix []byte) (int, error)` | both | `PrefixLen + length field`; TCP readers use it to reassemble (REQ-03, spec/02 §6) |
| `EncodeRequest(r Request) ([]byte, error)` | client | computes the request length from the timer to the end [SLMP §4.1 p.24] |
| `DecodeResponse(b []byte) (Response, error)` | client | exact length check; error layout per spec/02 §4 |
| `DecodeRequest(b []byte) (Request, error)` | server | exact length check |
| `EncodeResponse(h Header, data []byte) []byte` | server | end code 0000H [SLMP §4.2 p.26-29] |
| `EncodeErrorResponse(req Request, end uint16, at Route, extra []byte) []byte` | server | fields a-f echo route + command + subcommand [SLMP §4.2 p.29] |

Errors are `*DecodeError{Kind, Offset, Msg}` with `Kind` in `KindShort` (truncated), `KindLength` (length field != bytes present), `KindSubheader`, `KindHex` (ASCII char not 0-9A-F), `KindCommand` (unknown command/subcommand), `KindDevice` (unknown device code), `KindBody` (body malformed or not consumed exactly). The simulator maps kinds to end codes (§3.3); the codec never picks an end code.

### 2.3 Devices

```go
type Kind uint8 // KindBit, KindWord, KindDWord, KindLongTimer (4 words per point [SLMP §5.2 p.47])

type DeviceCode struct {
    Sym     string // "M", "TN", "STN", "LTN", ...         spec/04 §1
    Kind    Kind
    Bin     uint16 // binary code, e.g. 0x0090; 1-byte form = low byte (0000/0001)   [SLMP §5.2 p.39]
    ASCII4  string // "M***" (0002/0003)                                             [SLMP §5.2 p.38]
    ASCII2  string // "M*"   (0000/0001); "" = 0002/0003 only
    Hex     bool   // number base of the device number                               [SLMP §5.2 p.36-37]
    IQROnly bool   // LT*/LST*/LC*/LZ/RD                                             [SLMP §5.2 p.37]
}
var Devices []DeviceCode                 // the full spec/04 §1 table, one row per symbol, each row with its cite comment
func Lookup(sym string) (DeviceCode, bool) // also accepts SS/SC/SN as aliases of STS/STC/STN
type DeviceRef struct { Dev DeviceCode; No uint32 }

func AppendDevice(dst []byte, d DeviceRef, c DataCode, s Style) ([]byte, error)
func ParseDevice(b []byte, c DataCode, s Style) (DeviceRef, int, error)
```

- Field order: binary = number then code; ASCII = code then number [SLMP §5.2 p.46-50]. Widths per spec/04 §2.
- ASCII device code: accept `*` (2AH) or space as padding; emit `*` [SLMP §5.2 p.38 note *1]. DECISION.
- `S`: emit `S*` / `S***` like every other row (SIM-CHOICE and codec choice, OQ-12).
- `ZR` ASCII number in hex per the SLMP table (codec choice, OQ-41; the driver rejects ASCII+ZR, spec/04 §5.3).
- X/Y numbers are the numeric wire value; FX5 X/Y are rejected by the service in v1 (spec/04 §5.3, DECISION WI-19; OQ-11).

### 2.4 Command bodies (v1 set, spec/03 §2)

```go
type Body interface {
    Command() uint16
    Subcommand(s Style) uint16
    Append(dst []byte, c DataCode, s Style) ([]byte, error)
}
func NewRequest(h Header, timer uint16, s Style, b Body) (Request, error)
func ParseBody(r Request) (Body, Style, error) // server side; Style from the subcommand

type BatchRead   struct { Head DeviceRef; Points uint16; Bits bool }           // 0401 [SLMP §5.2 p.46-50]
type BatchWrite  struct { Head DeviceRef; Bits bool; BitVals []bool; Words []uint16 } // 1401 [SLMP §5.2 p.51-53]
type RandomRead  struct { Words, DWords []DeviceRef }                           // 0403 [SLMP §5.2 p.54-58]
type RandomWriteBits  struct { Points []BitPoint }                              // 1402 bit  [SLMP §5.2 p.59-60]
type RandomWriteWords struct { Words []WordPoint; DWords []DWordPoint }         // 1402 word [SLMP §5.2 p.59-62]
type BitPoint struct { Dev DeviceRef; On bool }   // set/reset 1 B (0001) or 2 B (0003)   [SLMP §5.2 p.59]
type WordPoint struct { Dev DeviceRef; Val uint16 }
type DWordPoint struct { Dev DeviceRef; Val uint32 }
type ReadTypeName struct{}                                                       // 0101 [SLMP p.138-141]
type RemotePassword struct { Lock bool; Password string }                       // 1631 lock / 1630 unlock [SLMP §5.7 p.142-146]
```

0619 loopback is **not** included: spec/03 marks it not-v1 and documents only its limit (1-960 bytes), not its layout.

Value helpers (response data and write data share one encoding [SLMP §5.2 p.41-43, 51]):

```go
func AppendBits(dst []byte, v []bool, c DataCode) []byte   // binary: 4 bits/point, first point upper nibble, pad odd; ASCII '0'/'1'
func ParseBits(b []byte, n int, c DataCode) ([]bool, error)
func AppendWords(dst []byte, v []uint16, c DataCode) []byte // binary LE; ASCII 4 hex chars upper first
func ParseWords(b []byte, n int, c DataCode) ([]uint16, error)
func ParseRandomRead(b []byte, nw, nd int, c DataCode) ([]uint16, []uint32, error)
type TypeName struct { Name string; Code uint16 }           // 16 ASCII chars space-padded + code [SLMP p.139-141]
func AppendTypeName(dst []byte, t TypeName, c DataCode) []byte
func ParseTypeName(b []byte, c DataCode) (TypeName, error)
```

Typed value conversion (Float32 word order, strings, 64-bit) is driver work, not codec (spec/04 §3, OQ-22).

### 2.5 Point limits as data (REQ-12)

```go
type Family uint8 // IQR, Q, L, IQF   (spec/06 §2.1 `Family`)

type Limits struct {
    ReadBits, WriteBits   int // 0401/1401 bit units
    ReadWords, WriteWords int // 0401/1401 word units
    RandomRead            int // 0403: max of word + dword access points
    RandomWriteBits       int // 1402 bit units
    RandomWriteWordCost   int // 1402 word units: max of words*12 + dwords*14
    LongCounterRead, LongTimerRead int // 0401 LCN / LTN,LSTN, 0 = not allowed  [MC §8.2 p.87]
}
func LimitsFor(f Family, s Style, c DataCode) Limits
```

Values from spec/03 §4.1 (Q/L/iQ-R) and §4.2 (FX5). FX5 ASCII "x 2" formulas become halved maxima (e.g. 0403 ASCII: `(w+d) x 2 <= 192` -> 96). FX5 uses the lower of the CPU and intelligent-module tables (spec/03 §4.3); the full intelligent-module table is not in the spec (gap G-A, §7). Client and simulator use the same table - a shared misreading here is only caught at L4.

### 2.6 End codes

`endcode.go` holds named constants only for codes with a cited meaning in spec/05 §1-2 or research/04 (e.g. `EndWordPoints = 0xC051 // [IQR-ETH §3.5 p.453]`). No category logic (that is driver work, spec/05 §2).

## 3. Simulator (`melsec/plcsim`)

### 3.1 API

```go
type Profile struct {
    Name        string
    Family      slmp.Family
    Frames      []slmp.Frame    // frames the port serves
    Styles      []slmp.Style    // subcommand styles accepted
    Devices     map[string]int  // symbol -> points of memory; absent = device not on this family
    MaxConns    int             // TCP connections
    HonourTimer bool            // monitoring timer applied (C05EH on expiry)
    RunWriteEnd uint16          // end code for a write refused in RUN
    PwLen       [2]int          // remote password min/max length
}
func Preset(name string) (Profile, error) // "iqr", "q", "l", "fx5"

type Options struct {
    Profile   Profile
    Code      slmp.DataCode     // per port, as the PLC parameter [IQR-ETH §2.2 p.322-323]
    Password  string            // "" = remote password disabled
    Clock     func() time.Time  // injectable; default time.Now
    OnRequest func(r slmp.Request) Fault // fault hook, nil = none
}
func New(o Options) *Sim
func (s *Sim) ListenTCP(addr string) (net.Addr, error) // ":0" allowed; returns bound address
func (s *Sim) ListenUDP(addr string) (net.Addr, error)
func (s *Sim) Close() error
func (s *Sim) Handle(conn ConnID, req []byte) (resp []byte, send bool) // transport-free core, used by servers and unit tests

// deterministic memory access for tests
func (s *Sim) SetWords(sym string, no uint32, v ...uint16) error
func (s *Sim) Words(sym string, no uint32, n int) ([]uint16, error)
func (s *Sim) SetBits(sym string, no uint32, v ...bool) error
func (s *Sim) Bits(sym string, no uint32, n int) ([]bool, error)
func (s *Sim) SetRun(run bool, onlineChange bool)
func (s *Sim) Log() []Exchange // every request/response pair, for assertions

type Fault struct {
    Delay   time.Duration // before replying (drives the monitoring-timer rule)
    Drop    bool          // read the request, send nothing
    Close   bool          // close the TCP connection after reading the request
    Raw     []byte        // send these bytes instead of the real response (garbage, truncation)
    EndCode uint16        // force an error response with this code
}
```

### 3.2 Family presets (DECISION: one preset per v1 family, module differences via fields)

| Field | `iqr` | `q` (QnU built-in) | `l` (LnCPU built-in) | `fx5` (CPU built-in) |
|---|---|---|---|---|
| Frames | 3E, 4E (SIM-CHOICE, OQ-02) | 3E [QNU-X §5.1.3 p.59] | 3E [L-ETH p.40] | 3E [FX5 §6.1 p.100] |
| Styles | QL, IQR [SLMP §5.2 p.36] | QL | QL | QL [FX5 §38.1 p.616] (OQ-14) |
| Devices | spec/04 §4 iQ-R column | Q/L column | Q/L column | FX5 column minus LC*/LZ (OQ-15) |
| MaxConns | 16 [IQR-START §2.1 p.34] | 16 [QNU-X §2 p.22] | 16 (spec/01 §2) | 8 [FX5 §2.1 p.27] |
| HonourTimer | yes [IQR-ETH §3.5 p.454] | no [QNU-X §5.1.3 p.59] | no (SIM-CHOICE, gap G-D) | no (SIM-CHOICE, OQ-35) |
| RunWriteEnd | 0055H (SIM-CHOICE, OQ-24) | 0055H [QNU-Y §5.1.4 p.63] | 0055H (spec/05 §10) | 0055H (SIM-CHOICE, OQ-24) |
| PwLen | 6-32 [SLMP §5.7 p.142] | 4 [SLMP §5.7 p.142] | 4 | 6-32 [FX5 §13.2 p.246] |

Memory sizes per device (`Devices` values) are DECISION, not PLC facts (spec/04 §4: ranges are parameter-dependent); default 8192 points per device, 65536 for D/W/R/ZR. The cmd binary and tests may override any field (e.g. Frames 3E+4E to model QJ71E71).

The 1E preset `fx3` (REQ-38) and its rules S-30..S-41 are designed in [mc1e-codec.md §3](mc1e-codec.md#3-simulator-preset-fx3-melsecplcsim); S-01..S-29 below apply to the SLMP presets only.

### 3.3 Behaviour rules

Each request runs the checks in this order; the first failing check answers (first detected error is returned [MC §5.3 p.44]). "Doc" = the code's documented text matches the case; "SIM-CHOICE" = case not documented.

| # | Rule | Response | Basis |
|---|---|---|---|
| S-01 | Data code differs from the port setting (ASCII to a binary port or reverse) | no response, request logged | [QNU-Y §5.1.4 p.63-64; FX5 §47.1 p.840] (C06FH); iQ-R/L SIM-CHOICE |
| S-02 | Unknown subheader, or 4E to a profile without 4E | TCP: close; UDP: drop | SIM-CHOICE (OQ-02, REQ-04; QnU 0050H layout not in spec, gap G-C) |
| S-03 | Length field != bytes present (UDP), or body not consumed exactly | C061H | Doc [IQR-ETH §3.5 p.454]; C061H is in the QnU and FX5 lists too [QNU-Y p.63; FX5 p.840] |
| S-04 | ASCII text not hex | C050H | Doc [IQR-ETH §3.5 p.453] |
| S-05 | Route other than own station 00/FF/03FF/00 | C05FH | built-in ports cannot route [SLMP §2.3 p.11-13]; code SIM-CHOICE by text [IQR-ETH §3.5 p.454] |
| S-06 | Remote password set and locked; any command except 1630/1631 (1631 → S-20) | C201H | Doc [MC §11.3 p.179; IQR-ETH §3.5 p.458]; also for ASCII [QNU-Y §5.1.4 p.64] |
| S-07 | Unknown command/subcommand, command outside v1 set, or Style not in profile | C059H | Doc (command/subcommand wrong or not supported) [IQR-ETH §3.5 p.453]; per-family rejection of 0002/0003 is SIM-CHOICE (OQ-14) |
| S-08 | Device code unknown to the codec | C05CH | SIM-CHOICE (request data incorrect, [IQR-ETH §3.5 p.453]) |
| S-09 | Device not in profile (spec/04 §4) | 4030H | SIM-CHOICE; text "device not supported" [IQR-CPU §34.4 p.542] |
| S-10 | Device excluded for the command (0401: LTS/LTC/LSTS/LSTC/LZ; 1401: LT*/LST*/LZ; 0403: LTS/LTC/LSTS/LSTC/LCS/LCC) | C05BH | exclusions [SLMP §5.2 p.47, 51, 55]; code SIM-CHOICE |
| S-11 | `iqr` only: TS/TC/STS/STC/CS/CC in 0403 or 1402 word units | 4032H | Doc [IQR-CPU §34.4 p.542] |
| S-12 | Bit units on a word device | C05CH | SIM-CHOICE |
| S-13 | Points 0 or over the limit: 0401/1401 words, LCN write not in 2-word units | C051H | Doc [IQR-ETH §3.5 p.453]; 0 = SIM-CHOICE |
| S-14 | 0401/1401 bit points 0 or over the limit | C052H | Doc [IQR-ETH §3.5 p.453] |
| S-15 | 1402 bit points over limit / 0403 or 1402 word+dword over limit | C053H / C054H | Doc [IQR-ETH §3.5 p.453] |
| S-16 | LTN/LSTN 0401 points not a multiple of 4 | C051H | rule [SLMP §5.2 p.47]; code SIM-CHOICE |
| S-17 | Head + points beyond the profile memory size | C056H | Doc (exceeds largest address) [IQR-ETH §3.5 p.453]; a real PLC may answer 4031H instead (spec/04 §4) |
| S-18 | 1401/1402 while RUN and online change disabled | `RunWriteEnd` | §3.2 row |
| S-19 | 1630 wrong password / wrong length for the family | C200H | wrong password Doc [IQR-ETH §3.5 p.458]; wrong length and iQ-R/FX5 lockout codes C810H-C816H SIM-CHOICE (gap G-B) |
| S-20 | 1630 when unlocked / 1631 when locked | 0000H, password not checked | Doc [SLMP §5.7 p.142, 144] (printed pages) |
| S-21 | 1631 from a connection other than the unlocking one | C204H | Doc [IQR-ETH §3.5 p.459] |
| S-22 | TCP close while unlocked -> locked; UDP: locked again after 10 min without communication (Clock) | state change | Doc [QNU-Y §10.3 p.169; FX5 §13.2 p.248; MC §11.3 p.179] |
| S-23 | `HonourTimer`, Timer != 0 and injected Delay > Timer x 250 ms | C05EH sent at Timer x 250 ms | Doc [SLMP §4.1 p.25; IQR-ETH §3.5 p.454] |
| S-24 | 4E | serial echoed in normal and error responses; error layout = 3E layout with 4E subheader | [SLMP §4.2 p.27]; error layout SIM-CHOICE (OQ-07) |
| S-25 | Error response fields a-d | own-station route | [SLMP §4.2 p.29] |
| S-26 | TCP connection beyond `MaxConns` | accept and close immediately | SIM-CHOICE from QnU socket chapter [QNU-Y §7.3 p.98] (OQ-31) |
| S-27 | TCP pipelining | requests on one connection handled strictly in order | SIM-CHOICE (OQ-08) |
| S-28 | UDP request while one is in progress | `q`/`l`/`fx5`: discarded; `iqr`: queued | [QNU-X §5.1.3 p.59; L-ETH p.40; FX5 §6.5 p.107; IQR-ETH §1.2 p.33] |
| S-29 | 0101 | name and code per preset: `iqr` "R04CPU"/4800H, `q` "Q03UDVCPU"/0366H, `l` "L06CPU"/0544H [SLMP p.139-141]; `fx5` "FX5UCPU"/0000H (SIM-CHOICE, OQ-09) | as cited |

Memory model (DECISION; encoding facts cited):

| Device kind | Storage | Access rules |
|---|---|---|
| Bit (M, X, Y, B, SM, TS, TC, CS, CC, STS, STC, ...) | `[]bool` | word units: 16 points per word, head = bit 0 [SLMP §5.2 p.42-43]; 0403/1402 dword: 32 points |
| Word (D, W, R, ZR, SD, SW, Z, TN, CN, STN, RD) | `[]uint16` | 0403/1402 dword = two consecutive words, low word at the lower number (SIM-CHOICE for integers, same as REAL [SLMP §5.2 p.42-43]; OQ-22) |
| DWord (LCN, LZ) | `[]uint16`, 2 per point | 0403/1402 dword; LCN 0401/1401 in 2-word units [SLMP §5.2 p.51] |
| Long timer (LTN, LSTN) | 4 words per point: current value (2), status (b0 coil, b1 contact), system | 0401 4 words per point [SLMP §5.2 p.47]; LTS/LTC/LSTS/LSTC are views on status b1/b0, writable only via 1402 bit units [MC §8.1 p.69]; system word stored as 0 (SIM-CHOICE) |
| Retentive aliases | SS/SC/SN share STS/STC/STN storage | spec/04 §1 |

Bit-in-word (`bit` attribute, spec/04 §5.1) needs no simulator support: the driver reads the word with 0401 and extracts the bit.

### 3.4 Transports

- TCP: per connection, read `PrefixLen` bytes, then `MessageLen - PrefixLen`; reassembly across segments. One goroutine per connection; `Handle` is serialised per Sim with a mutex (memory is shared by all connections, like one CPU).
- UDP: one datagram = one message; replies to the sender address.
- Fault hook runs after decoding and before the rules; `Drop`/`Close`/`Raw` replace the reply.

### 3.5 Binary `melsec/cmd/melsec-plcsim`

Flags: `-profile iqr|q|l|fx5`, `-tcp addr`, `-udp addr` (at least one), `-code binary|ascii`, `-frames 3E,4E`, `-password`, `-run` (start in RUN, online change off), `-config file.json` (Profile overrides + memory preload `{"D":{"100":[1,2,3]}}`, stdlib `encoding/json`). Logs one line per request at `-v` with hex dump. Exit on SIGINT/SIGTERM. The password flag is for local testing only and is never logged (REQ-34).

## 4. Test plan

### 4.1 Manual vectors (table-driven, `melsec/slmp/vectors_test.go`)

Each row is `{name, cite, code, bytes, decoded value}` and is checked in both directions (encode == bytes, decode(bytes) == value). Binary bytes are written as hex strings; ASCII as plain strings.

| ID | Vector | Cite (spec ref) |
|---|---|---|
| V-H1 | 3E request header ASCII `500000FF03FF0000180000` (length 24) and binary `50 00 00 FF FF 03 00 0C 00 00 00` (length 12), prefix only - command part not printed | [FX5 §37.1 p.578, 580] (spec/02 §2) |
| V-H2 | 4E serial 1234H: request `54 00 34 12 00 00`, response `D4 00 34 12 00 00`, ASCII `540012340000` | [SLMP §4.1 p.19; §4.2 p.27] |
| V-H3 | field encodings: network 1AH, I/O 03FFH, length 24, timer 10H (binary and ASCII) | [SLMP §4.1 p.20-25] |
| V-E1 | end code 0000H `00 00`; 0400H `00 04` / `0400` | [SLMP §4.2 p.29] |
| V-E2 | FX5 C051H error response binary `D0 00 00 FF FF 03 00 0B 00 51 C0 00 FF FF 03 00 ...` and ASCII (length 0016H) - command echo cut off in the manual; test the printed prefix and the length arithmetic | [FX5 §37.1 p.578, 580] (spec/02 §4) |
| V-D1 | M1234 `D2 04 00` / `D2 04 00 00`; B1234 (hex) `34 12 00`; ASCII M100 `000100` | [SLMP §5.2 p.40, 48] |
| V-R1..R6 | 0401: M100-107 bit (bin+ASCII), M100-131 word (bin+ASCII), T100-102 TN word (bin+ASCII), request and response | [SLMP §5.2 p.48-50] (spec/03 §3) |
| V-W1..W2 | 1401: M100-107 bit binary; D100-102 word binary | [SLMP §5.2 p.52-53] |
| V-RR1..2 | 0403 ASCII and binary, request and response, full bytes | [SLMP §5.2 p.56-57] - **transcribe from PDF**, spec/03 shows only the start (gap G-E) |
| V-RW1..4 | 1402 bit units ASCII + binary; 1402 word units ASCII + binary | [SLMP §5.2 p.60-62] - transcribe from PDF (gap G-E) |
| V-T1..2 | 0101 request `01 01 00 00` / `01010000`; response Q02UCPU, code 0263H (`63 02` / `0263`) | [SLMP p.141] |
| V-P1..4 | 1631 lock and 1630 unlock, ASCII and binary, 26-char password `abc...z` (`31 16 00 00 1A 00 61 62 ...`) | [SLMP §5.7 p.143-146] |
| V-V1 | word on wire D350 56ABH, D351 170FH -> `AB 56 0F 17` | [SLMP §5.2 p.43] |
| V-DERIVED | full 3E binary frame "read D100 x3" built from V-H1 header + V-W2 device bytes; labelled DERIVED (arithmetic, PO gap G-5), to be replaced by a hardware capture at L4 | spec/02 §2 + spec/03 §3 |

Transcription rule: the implementer copies bytes with `pdftotext -layout -f N -l N` (PDF index = printed + 2, docs/README.md); the black-box test author re-checks every row against the PDF independently and records PASS/FAIL per row in its report.

### 4.2 Fuzz targets (REQ-32, `melsec/slmp/fuzz_test.go`)

| Target | Property | Seeds |
|---|---|---|
| `FuzzDecodeResponse` | never panics; on success `len(Data)` consistent with the length field | all V-* responses, truncated and length-corrupted copies |
| `FuzzDecodeRequest` | never panics; on success `EncodeRequest(decoded) == input` (ASCII: modulo `*`/space padding) | all V-* requests |
| `FuzzMessageLen` | never panics; result >= `PrefixLen` or error | V-H* |
| `FuzzParseBody` | never panics; never allocates more than the input implies (points field is untrusted) | V-R*, V-W*, V-RR*, V-RW* |
| `FuzzSimHandle` (`melsec/internal/blackbox`) | `Sim.Handle` never panics; a reply, if sent, decodes with `DecodeResponse` | same corpus |

### 4.3 Simulator tests (`melsec/internal/blackbox/rules_test.go`)

One table-driven test per rule S-01..S-29, named `TestS01_...`; each case builds a request with the codec, calls `Sim.Handle`, asserts end code / no reply / state. Each preset runs the rules that differ by family (S-07, S-09, S-11, S-18, S-19, S-23, S-28, S-29). Memory tests: write then read every device kind of §3.3 in every unit (bit, word, dword, long timer) and both data codes, checked against `SetWords/Bits` (preloaded values) rather than against the codec alone.

### 4.4 Integration over real sockets (`melsec/internal/blackbox/integration_test.go`)

A test helper of about 40 lines (net.Conn + `MessageLen` + codec) acts as client. No production client is written in this step (DECISION: the driver transport is designed with REQ-15/16 later).

- Matrix: {TCP, UDP} x {binary, ASCII} x {3E, 4E} on `127.0.0.1:0`, preset `iqr` (all combinations valid) plus `fx5` (3E only; 4E must get no reply, S-02).
- Per cell: 0401/1401 bit and word round trip, 0403/1402 word+dword round trip, 0101, password unlock -> read -> lock.
- TCP specifics: the helper sends a request in 1-byte writes and the simulator reassembles it (REQ-03, server side); `Close` fault -> client sees EOF; `Delay` + client deadline -> timeout; 4E serial mismatch detected by the helper when `Raw` replays an old response.
- Connection limit: open MaxConns+1 connections, the last is closed (S-26).
- Two goroutines on two connections writing/reading disjoint ranges for 1 s under `-race`.

## 6. Non-goals for this step

- No EdgeX driver (`ProtocolDriver`), no profile validation, no request merging, no error categories/retries (REQ-01, 11, 13, 14 come later).
- No 1E frame, no serial (C24 / FX serial), no station-number extension frame, no device extension specification (008x), no 0619/0406/1406/0801/remote operations.
- No pipelining client (REQ-21), no production reconnect logic.
- No iQ-R password lockout timing (C810H-C816H stages), no per-model device ranges, no KeepAlive emulation.
- No Dockerfile, no CI changes, no new dependencies.
- Not an L3/L4 substitute: no OQ is closed by this work.

## 7. Spec gaps found while designing

| ID | Gap | Blocks | Handling now |
|---|---|---|---|
| G-A | FX5 intelligent-module limit table is only quoted by example (spec/03 §4.2); "lower of the two tables" (REQ-12) needs all values | FX5 row of `LimitsFor` | DOC task: read [FX5 §38.1 p.620-623], cite each value; architect then copies it into spec/03 §4.2 |
| G-B | End codes for wrong password length, and whether iQ-R/FX5 answer C200H or C810H on a wrong password | none (SIM-CHOICE S-19) | HW test at L4 |
| G-C | QnU 0050H response layout for a bad subheader is not in the spec | none (S-02 closes instead) | DOC: QNU-Y §5.1.4 p.63 |
| G-D | L CPU built-in monitoring-timer behaviour (QnU note covers QnU only) | none | DOC: L-ETH §5.1.3 |
| G-E | Full 0403 and 1402 example frames not transcribed in spec/03 §3 | vectors V-RR, V-RW | transcribe from SLMP p.56-62 and re-check independently |
| G-F | Codes for: device excluded for a command, bit units on a word device, unknown device code, LTN count not multiple of 4 | none (SIM-CHOICE S-08, S-10, S-12, S-16) | L4 negative tests |
| G-G | REQ-04 module identification still open (PO review 5.1) | driver, not this step | simulator models modules via `Frames` override |
