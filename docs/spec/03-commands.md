# Spec 03 - Commands

Source evidence: research/01 §4, research/02 §6, §8. 3E and 4E use the same command set in binary and ASCII [SLMP §5.1 p.30-33].

## 1. Subcommands for device access

| Subcommand | Meaning | Device code | Head device No. | Cite |
|---|---|---|---|---|
| 0000 | word units (word devices per word; bit devices 16 points per word), Q/L style | binary 1 B / ASCII 2 chars | binary 3 B / ASCII 6 digits | [SLMP §5.1 p.31; §5.2 p.36-40; MC §7.1 p.61] |
| 0001 | bit units, Q/L style | same | same | same |
| 0002 | word units, iQ-R/iQ-L style | binary 2 B / ASCII 4 chars | binary 4 B / ASCII 8 digits | same |
| 0003 | bit units, iQ-R/iQ-L style | same | same | same |
| 0080 / 0081 / 0082 / 0083 | device extension specification (0000/0001/0002/0003 OR 80H): link direct J\, module access U\G, CPU buffer memory, indirect via Z/LZ or word device | | | [SLMP App.1 p.208-210; MC §7.1 p.61] |
| 0040 / 00C0 | monitor condition (0403, 0801), Basic/High Performance/Process QCPU only | | | [MC §7.1 p.61; App.6 p.471-472] |

- Use 0000/0001 for Q/L targets and for Q/L-compatible access; 0002/0003 for iQ-R/iQ-L [SLMP §5.2 p.36].
- Long devices (LTS/LTC/LTN, LSTS/LSTC/LSTN, LCS/LCC/LCN), LZ and RD exist only with 0002/0003 [SLMP §5.2 p.37]. FX5 exception: OQ-15.
- Binary example M1234: 0000/0001 `D2 04 00`; 0002/0003 `D2 04 00 00` [SLMP §5.2 p.40].
- Extension specification is allowed only with 0401, 1401, 0403, 1402, 0801, 0406, 1406 and cannot be mixed with non-extension devices in one message [SLMP App.1 p.209-210]. Layout details: OQ-05, OQ-06.
- FX5 CPU lists 0000, 0001, 0080-0083 for device access; no 0002/0003 row (OQ-14) [FX5 §38.1 p.616; §38.2 p.628].

## 2. Command catalogue

| Function | Cmd | Subcommands | Q/L | iQ-R | FX5 (3E) | v1 (DECISION) |
|---|---|---|---|---|---|---|
| Batch read | 0401 | 0000-0003, 008x | yes | yes | 0000, 0001, 0080-0083 | **Yes** (0000-0003) |
| Batch write | 1401 | 0000-0003, 008x | yes | yes | same | **Yes** (0000-0003) |
| Random read | 0403 | 0000/0002, 008x | yes | yes | 0000, 0080, 0082 | **Yes** (double-word access points for the dword devices LTN, LSTN, LCN, LZ, as REQ-06 and spec/04 §5.1; 0403 excludes only LTS/LTC/LSTS/LSTC/LCS/LCC [SLMP §5.2 p.55]; mixed word/dword requests with long devices OQ-20). DECISION (WI-03) |
| Random write | 1402 | 0000-0003, 008x | yes | yes | 0000, 0001, 0080-0083 | **Yes** (dword devices LZ, LCN, LTN, LSTN; 1402 is the only write command the manual lists for long timer / long retentive timer contact, coil and current value [MC §8.1 p.69]) |
| Entry monitor / execute monitor | 0801 / 0802 | 0000/0002, 008x / 0000 | yes | yes | not listed | No (v2) |
| Block read / write | 0406 / 1406 | 0000/0002, 008x | yes | yes | 0000, 0080, 0082 | No (v2) |
| Label commands | 041A/141A/041C/141B | 0000 | no | yes | no | No |
| Buffer memory / extend unit | 0613/1613, 0601/1601 | 0000 | yes | yes | no | No |
| Remote RUN/STOP/PAUSE/latch clear/RESET | 1001/1002/1003/1005/1006 | 0000 | yes | yes | yes | No (safety) |
| Read type name | 0101 | 0000 | yes | yes | yes | **Yes** (connection check, diagnostics) |
| Remote password unlock / lock | 1630 / 1631 | 0000 | yes | yes | yes | **Yes** |
| Loopback | 0619 | 0000 | yes | yes | yes | No (0101 is used for health) |
| Clear error | 1617 | 0000 (FX5: 0001) | yes | yes | yes | No |
| On-demand | 2101 | 0000 | PLC -> client | | no | No |

Sources: [SLMP §5.1 p.30-33; MC §7.1 p.61-64; FX5 §38.1 p.616-619]. Clear error and on-demand are not usable on RJ71GN11-EIP [SLMP §5.1 p.33].

DECISION rationale: 0401/1401 cover all single-type resources; 0403/1402 are the only path for LZ and the documented write path for long timers; 0101 gives a cheap, side-effect-free health check; 1630/1631 are needed when remote password is enabled. Everything else is either out of the data-acquisition use case or plant-affecting.

## 3. Request/response layouts (v1 commands)

Order of device fields: **binary = head device No. then device code; ASCII = device code then head device No.** [SLMP §5.2 p.46-50].

### 0401 Batch read [SLMP §5.2 p.46-50]
Request data: head device + device code (order above), number of points (2 B / 4 chars). Response data: values only.
- Bit units binary: 4 bits per point, first point in the upper nibble; odd count padded with 0. ASCII: one char `0`/`1` per point [SLMP §5.2 p.41].
- Word units: 2 B per word LE (binary), 4 hex chars (ASCII). Bit device in word units: 16 points per word, head device in bit 0 [SLMP §5.2 p.42-43].
- LTN/LSTN: 4 words per point (points multiple of 4); LTS/LTC/LSTS/LSTC/LZ not allowed [SLMP §5.2 p.46-47].

Test vectors:
| Case | Request data (after header) | Response data | Cite |
|---|---|---|---|
| M100-M107 bit, binary | `01 04 01 00 64 00 00 90 08 00` | `00 01 00 11` | [SLMP §5.2 p.48] |
| M100-M107 bit, ASCII | `0401 0001 M* 000100 0008` | `00010011` | [SLMP §5.2 p.48] |
| M100-M131 word, binary | `01 04 00 00 64 00 00 90 02 00` | `34 12 02 00` | [SLMP §5.2 p.49] |
| M100-M131 word, ASCII | `0401 0000 M* 000100 0002` | `12340002` | [SLMP §5.2 p.49] |
| T100-T102 (TN) word, binary | `01 04 00 00 64 00 00 C2 03 00` | `34 12 02 00 EF 1D` | [SLMP §5.2 p.50] |
| T100-T102 word, ASCII | `0401 0000 TN 000100 0003` | `123400021DEF` | [SLMP §5.2 p.50] |

### 1401 Batch write [SLMP §5.2 p.51-53]
Request data: as 0401 + write data (same encoding as the 0401 response). No response data. Not writable: LTS/LTC/LTN, LSTS/LSTC/LSTN, LZ; LCN must be written in 2-word units [SLMP §5.2 p.51].
| Case | Request data | Cite |
|---|---|---|
| M100-M107 bit, binary | `01 14 01 00 64 00 00 90 08 00 11 00 11 00` | [SLMP §5.2 p.52] |
| D100-D102 word, binary | `01 14 00 00 64 00 00 A8 03 00 95 19 02 12 30 11` | [SLMP §5.2 p.53] |

### 0403 Random read [SLMP §5.2 p.54-58]
Request data: word access points (1 B / 2 chars), double-word access points (1 B / 2 chars), word devices, then double-word devices. Response: word values then double-word values (dword = 2 words, bit devices 32 points). Not allowed: LTS/LTC/LSTS/LSTC/LCS/LCC [SLMP §5.2 p.55]. On iQ-R, TS/TC/SS/SC/CS/CC in Read random, Write random (word units), Entry monitor or Execute monitor give 4032H [IQR-CPU §34.4 p.542]. Binary example start `03 04 00 00 04 03 ...` (4 word + 3 dword) [SLMP §5.2 p.57-58].

### 1402 Random write [SLMP §5.2 p.58-61]
- Bit units (0001/0003): bit access points (1 B), then per point device + set/reset. Set/reset: 0001 -> 1 B `01`/`00` (ASCII 2 chars); 0003 -> 2 B `01 00`/`00 00` (ASCII `0001`/`0000`) [SLMP §5.2 p.59].
- Word units (0000/0002): word points (1 B), dword points (1 B), then per device: device + value (2 B word / 4 B dword).

### 0101 Read type name [SLMP p.138-141]
Request: `01 01 00 00`. Response: model name 16 ASCII chars, space-padded (ASCII bytes also in binary) + model code 2 B LE (4 chars ASCII). Example Q02UCPU binary model code bytes `63 02` (0263H). Codes listed include R04CPU 4800H, R08CPU 4801H, R16CPU 4802H, R32CPU 4803H, R120CPU 4804H, Q03UDVCPU 0366H, L06CPU 0544H; an RCPU reached through a non-iQ-R station answers "RCPU"/0360H [SLMP p.139-141]. FX5 codes: OQ-09.

### 1630 Unlock / 1631 Lock [SLMP §5.7 p.142-146; MC §11.3 p.179-183]
Request: subcommand 0000, password length (2 B / 4 chars), password as ASCII bytes. Q/L: exactly 4 chars; iQ-R/iQ-L: 6-32 chars [SLMP §5.7 p.142]; FX5: the remote password parameter accepts 6-32 single-byte characters [FX5 §13.2 p.246]. No response data. Directly connected station only. Example lock binary `31 16 00 00 1A 00 61 62 ...` (26 chars) [SLMP p.143-146].

## 4. Per-request point limits

### 4.1 Q/L and iQ-R (SLMP / MC per-target table)

| Command | 0000/0001 (Q/L style) | 0002/0003 (iQ-R style) | Cite |
|---|---|---|---|
| 0401/1401 bit units | ASCII 3584, binary 7168 points | same | [SLMP §5.2 p.46, 51; MC App.5 p.466] |
| 0401/1401 word units | 960 words | same | same |
| 0401 LCN / LTN, LSTN | - | 1-480 / 1-240 points (LTN/LSTN: one timer point = 4 words, so the request's point count is in words, a multiple of 4, e.g. 8 for LT0-LT1) | [MC §8.2 p.87; SLMP §5.2 p.47] |
| 0403 | word + dword <= 192 (footnote OQ-05) | <= 96 | [SLMP §5.2 p.55] |
| 1402 bit | 188 | 94 | [SLMP §5.2 p.59] |
| 1402 word | word x 12 + dword x 14 <= 1920 | <= 960 | [SLMP §5.2 p.59] |
| 0801 | word + dword <= 192 | <= 96 | [SLMP §5.2 p.65] |
| 0406 | blocks <= 120; total points <= 960 | blocks <= 60; points <= 960 | [SLMP §5.2 p.71] |
| 1406 | blocks <= 120; blocks x 4 + points <= 960 | blocks <= 60; blocks x 9 + points <= 960 | [SLMP §5.2 p.75] |
| 0619 | 1-960 bytes | | [SLMP §5.9 p.202] |

### 4.2 iQ-F FX5 (3E)

FX5 has a "CPU module" table and an "Intelligent function module" table with different numbers (OQ-04). Values from the CPU module table [FX5 §38.1 p.616-619]:

| Command | ASCII | Binary |
|---|---|---|
| 0401/1401 bit (0001) | 1792 points | 3584 points |
| 0401/1401 word (0000) | 480 words | 960 words |
| 0403 (0000) | (word + dword) x 2 <= 192 | word + dword <= 192 |
| 1402 bit (0001) | 94 | 188 |
| 1402 word (0000) | (word x 12 + dword x 14) x 2 <= 1920 | word x 12 + dword x 14 <= 1920 |
| 0406 | blocks x 2 <= 120 and points x 2 <= 960 | blocks <= 120 and points <= 960 |
| 1406 | blocks x 2 <= 120 and (blocks x 4 + points) x 2 <= 760 | blocks <= 120 and blocks x 4 + points <= 760 |

Intelligent function module table differences (examples): 1401 binary 949 words, 0403 binary 123, 1406 770, 716 points per block for "the Ethernet module" [FX5 §38.1 p.620-623].

### 4.3 Limit policy - DECISION

- Limits are a per-family table in code, keyed by (family, command, subcommand, data code).
- For FX5 v1 uses the lower value of the two FX5 tables until OQ-04 closes (e.g. 1401 binary 949 words, 0403 binary 123).
- The service splits a read that exceeds the limit into several requests; a single resource whose own length exceeds the limit is rejected at profile validation.

## 5. Not in v1 but documented (for v2)

0801/0802, 0406/1406, remote operations (1001-1006 layouts [SLMP §5.6 p.131-137; MC §11.2 p.172-174]), 0619, 1617, extension specification (examples: W100 on network 1 binary `80 00 00 00 00 01 00 B4 00 00 01 00 F9`; ASCII `0080 00 J001 000 W* 000100 000` [SLMP App.1 p.211]). Remote RESET over TCP ends the connection; UDP recommended for remote operation [SLMP §5.6 p.131].

## 6. 1E command set (`Family=FX3`: 00H-03H in v1, REQ-38)

| Code | Function | v1 (FX3) | FX3U-ENET-ADP limit per request [FX3-ADP §7.4 p.68; §7.5.1 p.70] | MC A-target limit [MC App.5 p.470] | FX5 1E limit [FX5 §39.1 p.680] |
|---|---|---|---|---|---|
| 00H | batch read, bit units | yes | 256 points | 256 | 256 |
| 01H | batch read, word units | yes | bit devices 32 words (512 points); word devices 64 points; 32 when C200+ is specified | 128 words / 256 | 32 words / 64 |
| 02H | batch write, bit units | yes | 160 points | 256 | 160 |
| 03H | batch write, word units | yes | bit devices 10 words (160 points); word devices 64 points; 32 when C200+ | 40 words / 256 | 10 words / 64 |
| 04H / 05H | test (random write) bit / word | no (REQ-20) | 80 points / 10 words or 10 points; 05H not for C200-C255 | 80 / 40 | 80 / 10 |
| 06H-09H | monitor register / monitor | no | not served: outside 00H-05H, 13H-16H -> end code 50H [FX3-ADP §10.3.2 p.160] | 40 / 20 | not listed |
| 13H / 14H | remote RUN / STOP | no (REQ-20) | - | not listed | yes |
| 15H | read PLC model code | yes, connect check (OQ-50 resolved, C-18) | - | not listed | yes |
| 16H | loopback | no (REQ-20) | 254 bytes | not listed | 254 bytes |

FX3-ADP rules for 00H-03H:
- Word-unit access of a bit device (01H/03H on X, Y, M, S, TS, CS): head number a multiple of 16; for X/Y that is X000, X020, X040... (octal); M8000+ heads are 8000 + multiple of 16 [FX3-ADP §7.4 p.68 *1; §7.5.1 p.71].
- C0-C199 (16-bit) and C200-C255 (32-bit) never in one request [FX3-ADP §7.4 p.68 *3; §7.5.1 p.71 *2]. For C200-C255 current values the point count is twice the counter count and must be even, else end code 57H; data per counter = low word then high word, each low byte first; example: 32 counters C220-C251 = points field 40H (64) [FX3-ADP §7.5.5 p.80; §7.5.6 p.84]. So "32 when C200+" counts counters; the request field carries 64 (reading of the p.80 example; NEEDS-HW-TEST in WI-24).
- D0-D7999 and D8000-D8511 never in one request [FX3-ADP §7.5.1 p.71 *1]. The manual gives no end code for this; the bench answered 57H for D7999 x 2 (L4 log 2026-11-26).
- Odd bit count: 00H response and 02H write data are padded with one 0 nibble [FX3-ADP §7.5.2 p.72; §7.5.3 p.74].
- Points field 00H = 256 [FX3-ADP §7.5.2 p.72]. With the limits above, 00H is the only command where 256 is reachable.

L4 log 2026-11-26 (read-only probes): 01H D0 x 4 and 00H M100 x 12 answered normally; D0 x 65 (over the 64 limit) -> `81 57`; D99999 -> `81 58`. These match the 57H/58H meanings in spec/05 §1.1.

15H, in v1 as the FX3 connect check (C-18): response `95 00` + model code 1 B + `00` (ASCII shows `F300`, so not a 2-byte LE value); F3H = FX3U/FX3UC, F4H = FX3G/FX3GC, F5H = FX3S [FX3-ADP §7.6.3 p.90]. The bench answered `95 00 F3 00` (FX3U/FX3UC; L4 log 2026-11-26). 16H, not in v1: request `16 FF tt tt` + length 1 B + data, response `96 00` + length + data [FX3-ADP §7.7.1 p.92]; bench echoed 2 bytes (L4 log 2026-11-26).
