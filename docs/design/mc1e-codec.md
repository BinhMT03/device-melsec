# Design - 1E codec `melsec/mc1e` and simulator preset `fx3`

Status: design for implementation, 2026-11-26. Author: Solution Architect. Inputs: REQ-38 (spec/06), spec/02 §7, spec/03 §6, spec/04 §7, spec/05 §1.1, open-questions.md (OQ-26, OQ-48..50), L4 log `docs/test-reports/logs/2026-11-26-fx3-1e-probe.txt`. Work items: WI-22 (codec), WI-23 (simulator), WI-24 (L4). Labels `DECISION` and `SIM-CHOICE` as in [plc-simulator.md §0](plc-simulator.md#0-context-and-limits-of-this-step).

## 0. Scope

- 1E frame, binary code, TCP, `Family=FX3` (FX3U-ENET-ADP), commands 00H-03H (REQ-38). ASCII 1E, UDP 1E, 04H/05H/13H/14H/16H and other 1E modules are not built (REQ-20). 15H read model is built (OQ-50 accepted by the PO, open-questions C-18; §2.6).
- What the simulator proves is unchanged: agreement with our reading of the manuals (L2). The FX3 bench (L4) is the only evidence of PLC behaviour, and only for FX3U + FX3U-ENET-ADP.

## 1. Package layout - DECISION

```
melsec/
  mc1e/                package mc1e - pure 1E codec, stdlib only, no net/os/time, no import of melsec/slmp
    frame.go           Command, Request, Response, Encode/Decode, RequestLen, ResponseLen, DecodeError
    device.go          FX3 device table, DeviceRef, ParseAddress (octal X/Y), device field encode/parse
    limits.go          Model, segments (device ranges), per-command limits, Check
    values.go          bit (nibble) and word packing
    endcode.go         end/abnormal code constants, EndError
    *_test.go, testdata/fuzz/
  plcsim/mc1e.go       1E request handling for the `fx3` preset (rules S-30..S-41)
  internal/l4fx3/      test-only package (only *_test.go): env-gated L4 tests on the FX3 bench (WI-24)
```

Why not reuse `melsec/slmp`: the 1E frame has no length field, no route, 1-byte end codes, a 4 B + 2 B device field in the opposite order to 3E binary, and its own limits; sharing would add 1E branches to every slmp function. The only shareable code is the nibble packing (about 20 lines, same rule [SLMP §5.2 p.41; FX3-ADP §7.3.4 p.66]); duplicating it keeps `mc1e` independently testable and splittable. `plcsim` imports both codecs.

## 2. Codec API (`melsec/mc1e`)

Every exported constant, table row and layout function carries a `[TAG §x p.N]` comment (REQ-30). Values below are from spec/02 §7, spec/03 §6, spec/04 §7, spec/05 §1.1.

### 2.1 Frame

```go
type Command byte
const (
    ReadBits   Command = 0x00 // batch read, bit units   [FX3-ADP §7.5.2 p.72]
    ReadWords  Command = 0x01 // batch read, word units  [FX3-ADP §7.5.5 p.78]
    WriteBits  Command = 0x02 // batch write, bit units  [FX3-ADP §7.5.3 p.74]
    WriteWords Command = 0x03 // batch write, word units [FX3-ADP §7.5.6 p.82]
)
const OwnPC byte = 0xFF // fixed on the ADP [FX3-ADP §7.3.3 p.60]

type Request struct {
    Cmd    Command
    PC     byte      // OwnPC in the client; any value accepted by DecodeRequest (the simulator answers 5BH/10H)
    Timer  uint16    // x 250 ms, 0 = infinite
    Head   DeviceRef
    Points int       // wire points 1..256 (field 00H = 256); CN200+ counts 2 per counter
    Data   []byte    // 02H/03H write data, already packed (values.go)
}
func EncodeRequest(r Request) ([]byte, error)     // checks Cmd in 00H-03H, Points 1..256, len(Data) == WriteLen
func RequestLen(prefix []byte) (int, error)       // server framing: >= 12 B prefix -> total length; ErrCommand if prefix[0] > 03H
func DecodeRequest(b []byte) (Request, error)     // exact length; unknown device code -> *DecodeError{Kind: KindDevice}

type Response struct {
    Cmd      Command
    End      byte   // 00H = OK
    Abnormal byte   // only when End == 5BH
    Data     []byte // 00H/01H read data on success
}
func ResponseLen(req Request, prefix []byte) (int, error) // client framing from >= 2 B: OK -> 2 + data; 5BH -> 4; other -> 2
func DecodeResponse(req Request, b []byte) (Response, error) // subheader must be Cmd OR 80H; exact length
func EncodeResponse(cmd Command, data []byte) []byte
func EncodeErrorResponse(sub byte, end, abnormal byte) []byte // sub = request byte; 5BH adds abnormal + 00H
func (r Response) Err() error // nil or *EndError

type DecodeError struct { Kind ErrKind; Off int; Msg string } // KindShort, KindCommand, KindSubheader, KindDevice, KindLength
```

Framing (spec/02 §7): request = 12 B (00H/01H), 12 + ceil(n/2) (02H), 12 + 2n (03H); response = 2 + ceil(n/2) (00H OK), 2 + 2n (01H OK), 2 (02H/03H OK and any end code except 5BH), 4 (5BH: `5B`, abnormal, `00` [FX3-ADP §10.3.3 p.161; L4 log `81 5B 10 00`]).

### 2.2 Devices

```go
type Kind uint8 // KindBit, KindWord
type Device struct {
    Sym   string // X Y M S TS TN CS CN D R
    Code  uint16 // 5820H ... [FX3-ADP §7.5.1 p.71]
    Kind  Kind
    Octal bool   // X, Y
}
func Lookup(sym string) (Device, bool)             // only the 10 FX3 symbols; anything else false
type DeviceRef struct { Dev Device; No uint32 }    // No = numeric wire value (X17 -> 15)
func ParseAddress(sym, addr string) (DeviceRef, error) // addr in the device's base: octal (digits 0-7) for X/Y, decimal otherwise
func (r DeviceRef) String() string                  // "X017", "D8000"
```

Device field on the wire: number 4 B LE, then code 2 B LE (spec/04 §7).

### 2.3 Values

```go
func AppendBits(dst []byte, v []bool) []byte        // 4 bits/point, first point upper nibble, odd -> 0 nibble
func ParseBits(b []byte, n int) ([]bool, error)
func AppendWords(dst []byte, v []uint16) []byte     // low byte first
func ParseWords(b []byte, n int) ([]uint16, error)
```

Bit devices in word units use `AppendWords` (b0 of the first byte = head device [FX3-ADP §7.5.5 p.78]). CN200+ values are two words, low word first [FX3-ADP §7.5.5 p.80]; the driver composes the 32-bit value. Multi-word D/R values (Int32, Float32): low word at the lower device number [FX3-ADP §7.3.4 p.67].

### 2.4 Limits and rules

```go
type Model uint8 // FX3S, FX3G (also FX3GC), FX3U (also FX3UC); zero value invalid
type Segment struct{ First, Last uint32 } // inclusive, numeric
func Segments(m Model, sym string) []Segment // nil: not on this model. FX3U D = {0,7999},{8000,8511} [FX3-ADP §7.5.1 p.71]
func MaxPoints(cmd Command, d Device, head uint32) int // 256 / 32 words / 64 / 160 / 10 words / 64; 32 counters = 64 points for CN200+ [FX3-ADP §7.4 p.68; §7.5.5 p.80]
func Check(m Model, r Request) *RuleError
type RuleError struct { Rule string; End byte } // End = the manual code for that rule (spec/05 §1.1)
```

`Check` order and codes (also the simulator rule order, §3.2): device on model (56H) -> bit command on word device (58H) -> word-unit bit head multiple of 16 (58H) -> CN200+ even points (57H) -> head inside a segment (58H) -> points <= MaxPoints (57H) -> head + points inside the same segment (57H) -> write data length (57H). The driver calls `Check` at profile validation and before every request; it never sends a request that fails it.

### 2.5 End codes

Constants for 00H, 50H, 54H, 56H, 57H, 58H, 5BH, 60H and abnormal 10H, 11H, 18H with their [FX3-ADP §10.3.2 p.160; §10.3.3 p.161] citation. `EndError.Error()` = `melsec: 1E end code 57H cmd=01H` / `... end code 5BH abnormal 10H cmd=01H`. Category mapping (spec/05 §2) stays in the driver.

### 2.6 15H read model (OQ-50 accepted, C-18)

Build `ReadModel Command = 0x15` (request 4 B, response `95 00 mm 00` [FX3-ADP §7.6.3 p.90]) and its vector V1E-14. 16H and the other 1E commands are not built (REQ-20).

## 3. Simulator preset `fx3` (`melsec/plcsim`)

### 3.1 Profile

| Field | `fx3` | Basis |
|---|---|---|
| `MC1E` (new field, `mc1e.Model`) | `mc1e.FX3U`; non-zero switches the port to 1E | bench CPU FX3U (L4 log 15H = F3H) |
| Transport | TCP only; `ListenUDP` returns an error for a 1E profile | REQ-38 scope (the ADP also serves UDP [FX3-ADP §7.3 p.56]) |
| Code | binary only; `-code ascii` rejected by the cmd | REQ-38 |
| Devices / memory | FX3U column of spec/04 §7.1: X/Y 256, M 8512, S 4096, TS/TN 512, CS 256, CN 312 words (C0-199 one word, C200-255 two words at 200 + 2(n-200)), D 8512, R 32768 | [FX3-ADP §7.5.1 p.71]; CN layout DECISION (sim-internal) |
| MaxConns | 4 | [FX3-ADP §6.11 p.49] |
| HonourTimer | yes, 60H | [FX3-ADP §10.3.2 p.160] |
| Write in RUN | allowed | SIM-CHOICE (OQ-26) |
| Fault hook | `Options.OnRequest1E func(mc1e.Request) Fault`; `Fault.Abnormal byte` (new) used with `EndCode` 5BH | DECISION |

Framing in `serveConn`: read 1 byte; > 03H -> S-30; else read to 12 B, `mc1e.RequestLen`, read the rest. `Sim.Handle` dispatches on `Profile.MC1E` so `FuzzSimHandle1E` can drive it without sockets.

### 3.2 Rules (1E; S-01..S-29 do not apply to `fx3` except S-27)

| ID | Condition | Simulator response | Source |
|---|---|---|---|
| S-30 | Subheader byte > 03H other than 15H (covers 3E `50`, 4E `54`, ASCII `35` and 04H-FFH); 15H `15 FF tt tt` answers `95 00 F3 00` (PC No. != FFH: `95 5B 10 00`) | `sub OR 80H`, `50`; bytes already buffered on the connection are discarded; connection stays open | 50H [FX3-ADP §10.3.2 p.160]; 15H [FX3-ADP §7.6.3 p.90]; L4 log `D0 50`, `D4 50`, `B5 50`, `86 50`, `95 00 F3 00`. SIM-CHOICE: 04H/05H/13H/14H/16H get 50H although the ADP serves them (not v1, REQ-20); byte consumption (OQ-49) |
| S-31 | PC No. != FFH | `5B 10 00` | [FX3-ADP §10.3.3 p.161]; L4 log `81 5B 10 00` |
| S-32 | Device code unknown or not on the model | 56H | [FX3-ADP §10.3.2 p.160]; "not on the model" SIM-CHOICE (OQ-49) |
| S-33 | 00H/02H on a word device | 58H | [FX3-ADP §10.3.2 p.160] |
| S-34 | 01H/03H on a bit device, head not a multiple of 16 | 58H | [FX3-ADP §10.3.2 p.160] |
| S-35 | CN200+ with odd points | 57H | [FX3-ADP §7.5.5 p.80; §10.3.2 p.160] |
| S-36 | Head outside every segment of the device | 58H | [FX3-ADP §10.3.2 p.160]; L4 log D99999 `81 58` |
| S-37 | Points over the per-command limit | 57H | [FX3-ADP §7.4 p.68; §10.3.2 p.160]; L4 log D0 x 65 `81 57` |
| S-38 | Head + points leaves the head's segment (D7999/D8000, C199/C200, M7679/M8000, end of range) | 57H | [FX3-ADP §10.3.2 p.160]; D: L4 log `81 57`; C, M: SIM-CHOICE (OQ-49) |
| S-39 | Write data length != points | 57H | [FX3-ADP §10.3.2 p.160]. Over TCP the sim reads by points, so only `Handle` (fuzz, unit tests) can hit it |
| S-40 | Injected Delay > Timer x 250 ms, Timer != 0 | 60H at Timer x 250 ms; command not executed | [FX3-ADP §10.3.2 p.160]; "not executed" SIM-CHOICE (OQ-49) |
| S-41 | 5th TCP connection | accept and close | SIM-CHOICE (OQ-48), as S-26 |
| S-27 | Requests on one connection | strictly in order | half-duplex [FX3-ADP §7.2.2 p.54] |

Order of checks: S-30, S-31, then the `mc1e.Check` order (§2.4). Several errors: the first detected is returned [MC §18.2 p.395].

Cmd: `go run ./melsec/cmd/melsec-plcsim -profile fx3 -tcp 127.0.0.1:5000 -v`; `-udp`, `-code ascii`, `-frames`, `-password` rejected with a message for `fx3`; `-config` preload works with the 1E symbols.

## 4. Tests

### 4.1 Manual vectors (`melsec/mc1e/vectors_test.go`)

Copied from the PDF page with `pdftotext -layout -f N -l N` (FX3-ADP PDF = printed + 6; MC = printed + 2), never from the encoder. Each row is checked both ways where the manual prints both directions.

| ID | Vector (binary) | Cite |
|---|---|---|
| V1E-01 | 00H M100 x 8: req `00 FF 0A 00 64 00 00 00 20 4D 08 00`; resp `80 00 10 10 01 10` | [FX3-ADP §7.3.3 p.62] |
| V1E-02 | 00H M100 x 12: req `00 FF 0A 00 64 00 00 00 20 4D 0C 00`; resp `80 00 10 10 10 10 10 10` | [FX3-ADP §7.5.2 p.72]; request/response data also [MC §18.4 p.404] |
| V1E-03 | 02H M50 x 12: req `02 FF 0A 00 32 00 00 00 20 4D 0C 00 01 11 01 00 00 01`; resp `82 00` | [FX3-ADP §7.5.3 p.74] |
| V1E-04 | 01H Y000 x 1 word: req `01 FF 0A 00 00 00 00 00 20 59 01 00`; resp `81 00 9D 22` (Y000-Y007 = 9DH) | [FX3-ADP §7.5.5 p.78] |
| V1E-05 | 01H CN220, points 40H: req `01 FF 0A 00 DC 00 00 00 4E 43 40 00`; resp starts `81 00 4E 61 BC 00`, ends `40 01 B9 02`, 128 data bytes (only first and last counter printed: 12345678, 45678912) | [FX3-ADP §7.5.5 p.80] |
| V1E-06 | 03H D100 x 3: req `03 FF 0A 00 64 00 00 00 20 44 03 00 34 12 76 98 09 01`; resp `83 00` | [FX3-ADP §7.5.6 p.82]; request data also [MC §18.4 p.409] |
| V1E-07 | 03H CN220, points 40H: req starts `03 FF 0A 00 DC 00 00 00 4E 43 40 00 4E 61 BC 00`, ends `40 01 B9 02`; resp `83 00` | [FX3-ADP §7.5.6 p.84] |
| V1E-08 | 5BH responses `80 5B 12 00`, `82 5B 12 00` (layout; 12H is the manual's example value) | [FX3-ADP §7.3.2 p.59] |
| V1E-09 | header fields: `00 FF 0A 00`, `02 FF 0A 00`; timer 10H = `10 00`; PC No. FFH = `FF` | [FX3-ADP §7.3.2 p.59; MC §18.2 p.393-394] |
| V1E-10 | device fields: D100 = 4420H / 00000064H; D1234 = `D2 04 00 00 20 44`; Y005 = `05 00 00 00 20 59`; M60 = `3C 00 00 00 20 4D`; S38 = `26 00 00 00 20 53` | [FX3-ADP §7.5.1 p.70; §7.5.4 p.76 (device fields only, 04H not in v1); MC §18.4 p.398] |
| V1E-11 | numbers: X377 = 00FFH, X017 = 000FH, Y177 = 007FH, M8000 = D8000 = 1F40H, D8511 = 213FH, C200 = 00C8H, T511 = 01FFH, R32767 = 7FFFH, S4095 = 0FFFH | [FX3-ADP §7.5.1 p.71 (number column)] |
| V1E-12 | values: D350/D351 56ABH/170FH = `AB 56 0F 17`; M16 x 2 words = `12 AB CD 34`; M10 x 5 bits data = `10 10 10` | [FX3-ADP §7.3.4 p.66-67] |
| V1E-13 | word order: Float32 0.75 in D0-D1 reads D0 = 0000H, D1 = 3F40H; "12AB" in D2-D3 reads 3231H, 4241H | [FX3-ADP §7.3.4 p.67] |
| V1E-14 | `15 FF 0A 00` -> `95 00 F3 00` | [FX3-ADP §7.6.3 p.90] |

Do not transcribe (manual typos, spec/02 §7): M code printed `20 40` [FX3-ADP §7 p.53; §7.3.4 p.66 request part]; Y020 printed `80` in the binary 05H example [FX3-ADP §7.5.7 p.86].

L4 decode cases (`melsec/mc1e/bench_test.go`, labelled "L4 log 2026-11-26", decode only, not manual vectors): `81 57`, `81 58`, `81 5B 10 00`, `D0 50`, `D4 50`, `B5 50`, `81 00 C8 00 FB 5E 08 00` for D8000 x 3, `81 00` + 8 zero bytes for D0 x 4, `80 00` + 6 zero bytes for M100 x 12.

### 4.2 Fuzz targets (`melsec/mc1e/fuzz_test.go`, REQ-32)

| Target | Property | Seeds |
|---|---|---|
| `FuzzDecodeRequest` | no panic; on success `EncodeRequest(decoded) == input` | V1E requests |
| `FuzzDecodeResponse` | no panic for any (request, bytes) pair; on success `len(b) == ResponseLen` | V1E responses, L4 cases, truncations |
| `FuzzRequestLen` | no panic; result 12..12+512 or error | V1E request prefixes |
| `FuzzParseAddress` | no panic; on success `ParseAddress(sym, String-part)` round-trips; X/Y never accept 8 or 9 | `X17`, `X18`, `Y377`, `D8511`, `CN200` |
| `FuzzSimHandle1E` (`melsec/internal/blackbox`) | `Sim.Handle` on `fx3` never panics; a reply to a decodable request decodes with `DecodeResponse`; a reply to an undecodable one is a 2-byte `xx 50`/`xx 56`/`xx 57` or a 4-byte `xx 5B` (S-30, S-32, S-39, S-31) | same corpus |

`make fuzz-smoke` grows from 6 to 11 targets (`FUZZ_MC1E` list in the Makefile).

### 4.3 L2 (`melsec/internal/blackbox`)

One test per S-30..S-41 over a real TCP socket (`TestS30_...`), plus memory round trips for every FX3 device in bit and word units, CN200+ pairs and the D8000 segment, checked against `SetWords/SetBits` preloads. Expected end codes are written from the spec/05 §1.1 table, not from `mc1e.Check`.

### 4.4 L4 on the bench (WI-24, `melsec/internal/l4fx3`)

| Item | Rule |
|---|---|
| Gate | Every test calls `t.Skip` unless `MELSEC_L4_FX3_ADDR` is set (e.g. `10.1.1.5:5000`), so `make test` stays offline-green |
| Read-only default | Only 00H/01H unless `MELSEC_L4_FX3_WRITE` names an Owner-approved scratch range, e.g. `D7000-D7019,M7000-M7015`; any address outside it is refused by the test helper before sending. Never M8000+/D8000+ |
| Restore | Before a write the test reads the originals; `t.Cleanup` writes them back and reads again; a restore mismatch fails the test and is logged first |
| Connections | One TCP connection per test, sequential (no `t.Parallel`), 1 s pause between connects (OQ-48); the connection-limit probe runs only with `MELSEC_L4_FX3_CONN=1` because it can drop other clients |
| Transport helper | Test-only: dial, write, read 2 B, `mc1e.ResponseLen`, read the rest, 3 s deadline; `Timer` 0010H |
| Log | Every request/response in hex via `t.Logf`; run with `-v` and `tee` into `docs/test-reports/logs/` |
| Cases | L4-01 first/last number of every FX3U device group incl. M8000/M8511, D8000/D8511, CN199, CN200 (2 points), R32767, X377/Y377 (octal); L4-02 limits at the boundary (00H 256; 01H 64/65 words, 32/33 bit words, CN200+ 64/66 points and odd count); L4-03 rule probes (S-33, S-34, S-36, S-38 incl. C199/C200 and M7679/M8000 for OQ-49, PC No. 01H); L4-04 unsupported command 06H and bytes consumed (OQ-49); L4-05 write/read-back of 02H, 03H word and 03H bit-word in the scratch range, PLC RUN/STOP state stated by the Owner in the report (OQ-26); L4-06 connection limit (OQ-48, opt-in) |
| Not automatable | OQ-22 word order for FX3 needs a known value set in GX Works2 by the Owner (e.g. Float32 0.75 in two scratch D words), then read with L4-01 |

## 6. Non-goals

ASCII 1E; UDP 1E; 04H/05H/13H/14H/16H; FX3U-ENET, FX3U-ENET-L, E71 and FX5 1E; FX3S/FX3G range selection (deferred, C-18); a production client in `mc1e` (no I/O by design); writes to M8000+/D8000+ (spec/04 §7.4).
