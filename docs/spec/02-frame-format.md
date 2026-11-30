# Spec 02 - Frame format (3E, 4E, 1E)

Source evidence: research/01 §3, research/04 §2, §4. All VERIFIED-MANUAL unless marked.

## 1. Encoding rules

| Rule | Binary | ASCII | Cite |
|---|---|---|---|
| Multi-byte numeric fields | little-endian (low byte first) | hex text, capital letters, upper digit first | [SLMP §4.1 p.21, 24; §5.2 p.40; MC §5.1 p.39] |
| Size of one field | n bytes | 2n characters | [SLMP §4.1 p.19-25] |
| 4E serial No. | low byte first | upper digit first | [SLMP §4.1 p.19] |
| TCP/UDP headers | added by the IP stack, not part of the message | same | [SLMP §4.1 p.18] |
| Relative size | about half of ASCII | - | [SLMP §2.1 p.10] |
| Remote-password and model-name characters | ASCII bytes even in binary mode | ASCII | [SLMP §5.7 p.142; p.141] |

## 2. 3E / 4E request

Field order [SLMP §4.1 p.18 (image); MC §5.2 p.41]. MC calls fields 2-5 the "access route" and the station No. "PC No." [MC §6.1 p.48, §6.2 p.52].

| # | Field | Binary bytes | ASCII chars | Value | Cite |
|---|---|---|---|---|---|
| 1 | Subheader 3E | 2: `50 00` | 4: `5000` | fixed | [SLMP §4.1 p.19; MC §5.3 p.42] |
| 1 | Subheader 4E | 6: `54 00` + serial (2, LE) + `00 00` | 12: `5400` + serial (4) + `0000` | serial 0000H-FFFFH chosen by client, echoed | [SLMP §4.1 p.19; MC §5.3 p.42] |
| 2 | Network No. | 1 | 2 | 00H own network; 01H-EFH other network | [SLMP §4.1 p.20] |
| 3 | Station No. (PC No.) | 1 | 2 | FFH own station; 01H-78H station; 7DH assigned control/master; 7EH present control/master | [SLMP §4.1 p.20; MC §6.2 p.52] |
| 4 | Module I/O No. | 2 LE | 4 | 03FFH own/control CPU; 03E0H-03E3H multi-CPU No.1-4; 03D0H-03D3H redundant system targets; 0000H-01FFH (iQ-R to 02FFH) multidrop = start I/O / 16 | [SLMP §4.1 p.21-22; MC §6.2 p.55-56] |
| 5 | Multidrop station No. | 1 | 2 | 00H unless multidrop (00H-1FH) | [SLMP §4.1 p.23; MC §6.2 p.55] |
| 6 | Request data length | 2 LE | 4 | bytes of the encoded message from field 7 to end (in ASCII one character = one byte) | [SLMP §4.1 p.24; MC §5.3 p.43; FX5 §37.1 p.586] |
| 7 | Monitoring timer | 2 LE | 4 | see §5 | [SLMP §4.1 p.25] |
| 8 | Command | 2 LE (0401 -> `01 04`) | 4 (`0401`) | spec/03 | [SLMP §5.1 p.30] |
| 9 | Subcommand | 2 LE | 4 | spec/03 | [SLMP §5.2 p.46] |
| 10 | Request data | per command | per command | spec/03 | |

4E bytes after the serial: MC diagram labels them "(Free)" but its text inserts 0; SLMP calls them fixed value. Send `00 00` [MC §5.3 p.42; SLMP §4.1 p.19].

Binary byte offsets (DECISION: derived arithmetic from the sizes above, for the codec):

| Field | 3E offset | 4E offset |
|---|---|---|
| Subheader | 0-1 | 0-5 (serial at 2-3) |
| Network / Station | 2 / 3 | 6 / 7 |
| Module I/O No. | 4-5 | 8-9 |
| Multidrop | 6 | 10 |
| Data length | 7-8 | 11-12 |
| Monitoring timer | 9-10 | 13-14 |
| Command / Subcommand | 11-12 / 13-14 | 15-16 / 17-18 |
| Request data | 15+ | 19+ |

ASCII offsets are double the binary offsets.

Manual examples (test vectors):
- FX5 3E own-station header, ASCII `5000 00 FF 03FF 00 0018 0000` (length 24); binary `50 00 00 FF FF 03 00 0C 00 00 00` (length 12) [FX5 §37.1 p.578, 580]. Command part cut off in the figures.
- 4E subheader serial 1234H: binary request `54 00 34 12 00 00`, response `D4 00 34 12 00 00`; ASCII request `5400 1234 0000` [SLMP §4.1 p.19; §4.2 p.27].
- Field encodings: network 1AH -> ASCII `1A`; I/O 03FFH -> ASCII `03FF` / binary `FF 03`; length 24 -> `0018` / `18 00`; timer 10H -> `0010` / `10 00` [SLMP §4.1 p.20-25].

## 3. 3E / 4E response

| # | Field | Binary | ASCII | Notes | Cite |
|---|---|---|---|---|---|
| 1 | Subheader | 3E `D0 00`; 4E `D4 00` + serial + `00 00` | `D000`; `D400`+serial+`0000` | serial echoed | [SLMP §4.2 p.27] |
| 2-5 | Access route | as request | as request | echo of request | [SLMP §4.2 p.26] |
| 6 | Response data length | 2 LE | 4 | from end code to end of message | [SLMP §4.2 p.28; MC §5.3 p.43] |
| 7 | End code | 2 LE | 4 | 0000H = success; else error (spec/05) | [SLMP §4.2 p.29; MC §5.3 p.44] |
| 8 | Response data | per command | per command | absent for commands without data | [MC §5.2 p.41] |

Command and subcommand are not echoed in a normal response [SLMP §4.2 p.26].

End-code encodings: success `0000` / `00 00`; 0400H -> `0400` / `00 04` [SLMP §4.2 p.29]; C051H binary `51 C0`, ASCII `C051` [FX5 §37.1 p.578, 580].

## 4. 3E / 4E error response

After a non-zero end code the response data holds [SLMP §4.2 p.26, 29; MC §5.3 p.44; FX5 §37.1 p.589]:

| # | Field | Binary | ASCII |
|---|---|---|---|
| a | Error-responding network No. | 1 | 2 |
| b | Error-responding station No. | 1 | 2 |
| c | Error-responding module I/O No. | 2 LE | 4 |
| d | Error-responding multidrop No. | 1 | 2 |
| e | Command (echo) | 2 LE | 4 |
| f | Subcommand (echo) | 2 LE | 4 |
| g | Command-specific error data | only "when defined by command" | |

- a-d identify the station that raised the error and may differ from the request route [SLMP §4.2 p.29].
- Examples (FX5, C051H): binary `D0 00 00 FF FF 03 00 0B 00 51 C0 00 FF FF 03 00 ...` (length 0BH = 11); ASCII `D000 00 FF 03FF 00 0016 C051 00 FF 03FF 00 ...` (length 16H = 22) [FX5 §37.1 p.578, 580]. Length arithmetic (2+5+2+2 = 11; 4+10+4+4 = 22) is a research check and matches.
- 4E error response: no example printed; assumed same layout with 4E subheader (OQ-07, NEEDS-SIM-TEST).
- Decoder rule (DECISION): with a non-zero end code, parse a-f if the length allows; never fail decoding because g is present or absent.

## 5. Monitoring timer

| Item | Value | Cite |
|---|---|---|
| Meaning | time the receiving module waits for the access destination to process | [SLMP §4.1 p.25] |
| 0000H | wait until processing completes (unlimited) | [SLMP §4.1 p.25; MC §5.3 p.43] |
| 0001H-FFFFH | x 250 ms | same |
| Recommended | own station 01H-28H (0.25-10 s); other station 02H-F0H (0.5-60 s) | same |
| Expiry | module returns C05EH (iQ-R) | [IQR-ETH §3.5 p.454] |
| QnU built-in port | value ignored for 4E/3E/1E | [QNU-X §5.1.3 p.59] |
| FX3U-ENET-ADP (1E) | 0000H infinite; 1-FFFFH x 250 ms; 1-40 recommended; expiry = end code 60H | [FX3-ADP §7.3.3 p.60; §10.3.2 p.160] |
| FX5 | 0000H waits indefinitely; 0001H-FFFFH "supported only for Ethernet modules"; Precautions: specify 0000H for the CPU module (what the CPU port does with a non-zero value: OQ-35) | [FX5 §37.1 p.587] |

DECISION: protocol property `MonitoringTimer` in 250 ms units, default 0010H (4 s, inside the own-station recommendation); default 0000H for FX5 CPU built-in; `Family=FX3` keeps 0010H (inside the ADP 1-40 recommendation). The client-side response timeout (spec/05) must exceed the monitoring timer.

## 6. Data length rules

- Request length counts bytes of the encoded message from the monitoring timer to the end of request data (unit: byte; in ASCII one character is one byte) [SLMP §4.1 p.24; FX5 §37.1 p.586].
- Response length counts from the end code to the end [SLMP §4.2 p.28].
- Decoder MUST read exactly `header + length` bytes; for TCP, reassemble across segments (DECISION; the manuals put TCP segmentation in the stack, [SLMP §4.1 p.18]).
- Length mismatch is a C057H/C058H/C061H error at the PLC [IQR-ETH §3.5 p.453-454].
- No total-message maximum is documented (OQ-01); v1 bounds messages by per-command point limits (spec/03 §4).

## 7. 1E frame (v1 for `Family=FX3` only, REQ-38)

Scope (REQ-38, Owner decision 2026-11-26): binary code, TCP, FX3U-ENET-ADP, commands 00H-03H. ASCII 1E, UDP 1E, other 1E modules (FX3U-ENET, FX3U-ENET-L, E71, FX5) and other commands stay REQ-20. The ADP speaks an "A compatible 1E frame" subset, TCP or UDP, binary or ASCII [FX3-ADP §7 p.53; §7.3 p.56]; FX3-ADP is the primary source, MC §18 the generic one.

Request [FX3-ADP §7.3.2 p.59; §7.3.3 p.60; MC §18.1 p.391; §18.2 p.392-394]:

| Field | Binary bytes | Value / rule | Cite |
|---|---|---|---|
| Subheader | 1 | command code, b7 = 0 (command); 00H-03H in v1 | [FX3-ADP §7.3.3 p.60; MC §18.2 p.392] |
| PC No. | 1 | fixed FFH on the ADP (MC allows 01H-40H for other stations via E71; not on the ADP) | [FX3-ADP §7.3.3 p.60; MC §18.2 p.393] |
| Monitoring timer | 2 LE | 0000H wait forever; 0001H-FFFFH x 250 ms; 1-40 (0.25-10 s) recommended | [FX3-ADP §7.3.3 p.60; MC §18.2 p.394] |
| Head device number | 4 LE | numeric value (X/Y octal numbers are converted, spec/04 §7) | [FX3-ADP §7.5.1 p.70; MC §18.4 p.397] |
| Device code | 2 LE | e.g. D = 4420H, sent `20 44` | [FX3-ADP §7.5.1 p.70-71; MC §18.4 p.398] |
| Number of points | 1 | 00H = 256 | [FX3-ADP §7.5.2 p.72; MC §18.4 p.403] |
| Fixed | 1 | 00H | [FX3-ADP §7.5.2 p.72; MC §18.4 p.403] |
| Write data (02H, 03H) | n | spec/04 §7.3 | [FX3-ADP §7.5.3 p.74; §7.5.6 p.82] |

Response [FX3-ADP §7.3.2 p.59; §7.3.3 p.61; §10.3.3 p.161]:

| Case | Bytes | Cite |
|---|---|---|
| Normal | subheader (command OR 80H), end code 00H, read data (00H/01H only) | [FX3-ADP §7.3.3 p.60-61; MC §18.2 p.392] |
| Error, end code not 5BH | subheader, end code (2 bytes total) | [FX3-ADP §7.3.3 p.61]; L4 log 2026-11-26 (`81 57`, `81 58`) |
| Error, end code 5BH | subheader, `5B`, abnormal code (10H-18H), `00` (4 bytes total) | [FX3-ADP §7.3.2 p.59 (`80 5B 12 00`); §7.3.3 p.61; §10.3.3 p.161]; L4 log 2026-11-26 (`81 5B 10 00`) |

- No length field and no network / I/O / multidrop fields [MC §18.1 p.391]. Framing (DECISION): request length follows from the command and point count (12 B for 00H/01H; 12 + ceil(n/2) for 02H; 12 + 2n for 03H); response length follows from the request and the end code (table above; 00H data = ceil(n/2) B, 01H data = 2n B [FX3-ADP §7.3.4 p.66-67]). TCP reads are reassembled to that length.
- Difference between manuals: MC and FX5 show the 5BH response as `5B` + one abnormal byte [MC §18.2 p.395; FX5 §37.2 p.604]; FX3-ADP and the bench append `00` (above). The FX3 decoder expects 4 bytes.
- Half-duplex: send the next request only after the response [FX3-ADP §7.2.2 p.54]. If no response arrives, resend after the monitoring time [FX3-ADP §7.2.2 p.54].
- Requests are served at END processing of the PLC scan [FX3-ADP §7.2.3 p.55].
- Example (binary, M100 x 8 bit read): request `00 FF 0A 00 64 00 00 00 20 4D 08 00`, response `80 00 10 10 01 10` [FX3-ADP §7.3.3 p.62].
- Bench (L4 log 2026-11-26, `docs/test-reports/logs/2026-11-26-fx3-1e-probe.txt`): 3E binary, 4E binary and 3E ASCII requests are answered `D0 50`, `D4 50`, `B5 50`, i.e. the first byte is read as a 1E subheader and rejected with end code 50H (spec/05 §1.1). The connection stays open after each reply (Owner probe statement; the log uses one connection per case).
- Manual typos, not used: the M device code is printed `20H 40H` instead of `20H 4DH` in [FX3-ADP §7 p.53] and [FX3-ADP §7.3.4 p.66]; the 05H example prints Y020 as `80H` in binary but `00000010` in ASCII [FX3-ADP §7.5.7 p.86-87].

## 8. Station-number extension frame

Subheader `68 00` / `E8 00`, binary only, CC-Link IE TSN only [SLMP §2.1 p.10; §4.1 p.18-25]. Out of scope.
