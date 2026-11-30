# Spec 04 - Devices and addressing

Source evidence: research/02 (primary), research/01 §4.1. 3E/4E device-access commands in §1-6; 1E (`Family=FX3`) in §7.

## 1. Device code table

[SLMP §5.2 p.36-38]; same values in [MC §8.1 p.68-69]. ASCII: 4-char form for 0002/0003, 2-char form for 0000/0001; `*` = 2AH or space [SLMP §5.2 p.38 note *1]. Binary: 2 B (LE) for 0002/0003, 1 B for 0000/0001 [SLMP §5.2 p.39]. Base = notation of the device number.

| Device | Sym | Kind | ASCII 4 (2) | Binary 2 B (1 B) | Base | Notes |
|---|---|---|---|---|---|---|
| Special relay | SM | bit | `SM**` (`SM`) | 0091H (91H) | dec | |
| Special register | SD | word | `SD**` (`SD`) | 00A9H (A9H) | dec | |
| Input | X | bit | `X***` (`X*`) | 009CH (9CH) | hex | FX5: octal on the PLC, rejected in v1 (OQ-11, §5.3 WI-19) |
| Output | Y | bit | `Y***` (`Y*`) | 009DH (9DH) | hex | FX5: octal on the PLC, rejected in v1 (OQ-11, §5.3 WI-19) |
| Internal relay | M | bit | `M***` (`M*`) | 0090H (90H) | dec | local devices not accessible |
| Latch relay | L | bit | `L***` (`L*`) | 0092H (92H) | dec | |
| Annunciator | F | bit | `F***` (`F*`) | 0093H (93H) | dec | |
| Edge relay | V | bit | `V***` (`V*`) | 0094H (94H) | dec | local not accessible |
| Link relay | B | bit | `B***` (`B*`) | 00A0H (A0H) | hex | |
| Data register | D | word | `D***` (`D*`) | 00A8H (A8H) | dec | incl. extended data register; local not accessible |
| Link register | W | word | `W***` (`W*`) | 00B4H (B4H) | hex | incl. extended link register |
| Timer contact / coil / current | TS / TC / TN | bit / bit / word | `TS**` `TC**` `TN**` (`TS` `TC` `TN`) | 00C1H / 00C0H / 00C2H | dec | |
| Long timer contact / coil / current | LTS / LTC / LTN | bit / bit / dword | `LTS*` `LTC*` `LTN*` (none) | 0051H / 0050H / 0052H | dec | 0002/0003 only |
| Retentive timer contact / coil / current | STS / STC / STN | bit / bit / word | `STS*` `STC*` `STN*` (`SS` `SC` `SN`) | 00C7H / 00C6H / 00C8H | dec | |
| Long retentive timer contact / coil / current | LSTS / LSTC / LSTN | bit / bit / dword | `LSTS` `LSTC` `LSTN` (none) | 0059H / 0058H / 005AH | dec | 0002/0003 only |
| Counter contact / coil / current | CS / CC / CN | bit / bit / word | `CS**` `CC**` `CN**` (`CS` `CC` `CN`) | 00C4H / 00C3H / 00C5H | dec | |
| Long counter contact / coil / current | LCS / LCC / LCN | bit / bit / dword | `LCS*` `LCC*` `LCN*` (none) | 0055H / 0054H / 0056H | dec | 0002/0003 only (FX5: OQ-15) |
| Link special relay | SB | bit | `SB**` (`SB`) | 00A1H (A1H) | hex | |
| Link special register | SW | word | `SW**` (`SW`) | 00B5H (B5H) | hex | |
| Step relay | S | bit | printed `S**` (`S***`), OQ-12 | 0098H (98H) | dec | read only; models with S only |
| Direct access input / output | DX / DY | bit | `DX**` `DY**` (`DX` `DY`) | 00A2H / 00A3H | hex | |
| Index register | Z | word | `Z***` (`Z*`) | 00CCH (CCH) | dec | local not accessible |
| Long index register | LZ | dword | `LZ**` (none) | 0062H (none) | dec (blank in SLMP table; decimal in [IQR-APP §22.1 p.374; FX5 §38.2 p.626]) | 0002/0003 only |
| File register, block switching | R | word | `R***` (`R*`) | 00AFH (AFH) | dec | |
| File register, serial No. | ZR | word | `ZR**` (`ZR`) | 00B0H (B0H) | hex per SLMP/MC; decimal per iQ-R CPU manual (OQ-41) | "use file register of each program" not accessible |
| Refresh data register | RD | word | `RD**` (none) | 002CH (none) | dec | 0002/0003 only |

- Extended data register D65536+ / extended link register W10000+: if the target does not support them, use ZR [SLMP §5.2 p.38 note *4].
- Extension-specified devices (U\G 00ABH, HG 002EH, J\ X/Y/B/SB/W/SW) [SLMP App.1 p.211-216] are not in v1.

## 2. Field widths per subcommand

| Field | 0000 / 0001 | 0002 / 0003 | Cite |
|---|---|---|---|
| Device code, binary | 1 B | 2 B LE | [SLMP §5.2 p.39; MC §8.1 p.66] |
| Device code, ASCII | 2 chars | 4 chars | same |
| Head device No., binary | 3 B LE | 4 B LE | [SLMP §5.2 p.40] |
| Head device No., ASCII | 6 digits | 8 digits (10 with extension) | [SLMP §5.2 p.39; MC §8.1 p.67] |
| Number of points | 2 B / 4 chars | same | [SLMP §5.2 p.40] |
| Bit/word/dword access counts (0403, 1402) | 1 B / 2 chars | same | [SLMP §5.2 p.45] |

- ASCII device number is written in the device's base (decimal or hex), upper digit first, zero padded [SLMP §5.2 p.39]. Example ASCII M100 = `000100`; binary M100 = `64 00 00` [SLMP §5.2 p.48].
- Binary device number is the numeric value (decimal devices converted to binary) [SLMP §5.2 p.40]. Example B1234 (hex) = `34 12 00` [SLMP §5.2 p.40].

## 3. Data encoding

| Item | Rule | Status / cite |
|---|---|---|
| Word on the wire (binary) | low byte first; D350 = 56ABH, D351 = 170FH -> `AB 56 0F 17` | VERIFIED-MANUAL [SLMP §5.2 p.43] |
| Bit units, binary | 4 bits per point, first point upper nibble, pad odd count | VERIFIED-MANUAL [SLMP §5.2 p.41] |
| Bit units, ASCII | one char `0`/`1` per point | VERIFIED-MANUAL [SLMP §5.2 p.41] |
| Bit device in word units | 16 points per word; head device = bit 0; ASCII word shown as 4 hex chars with head at bit 0 | VERIFIED-MANUAL [SLMP §5.2 p.42-43] |
| 32-bit float (REAL) | 2 words, lower device No. holds the low 16 bits (0.75 -> D0 = 0000H, D1 = 3F40H) | VERIFIED-MANUAL [SLMP §5.2 p.42-43] |
| 32-bit integer in two words of a word device (0401/1401) | DECISION (WI-02, approved by Owner 2026-11-25, see below): same word order as REAL (low word in the lower device No.). No 0401/1401 integer example; the order is documented for REAL [SLMP §5.2 p.42-43], and the 0403 example reads D1500-D1501 (D1500 = 4F4EH, D1501 = 4C54H) as the double word 4C544F4EH, i.e. lower device No. = low word [SLMP §5.2 p.56] | NEEDS-HW-TEST (OQ-22). Inferred from those two documented layouts; not stated for 0401/1401 integers |
| 32-bit value of a dword device (LTN, LSTN, LCN, LZ) via 0403/1402 | One 4-byte double-word field per point [SLMP §5.2 p.55-56, 59], encoded like every multi-byte numeric field: binary low byte first, ASCII upper digit first [SLMP §4.1 p.22, 24; §5.2 p.40]. The service chooses no word order | VERIFIED-MANUAL (frame encoding); the value meaning of each device is not re-checked on hardware |
| 64-bit (LREAL, Int64) in four words | Not documented in the manuals read (OQ-22). DECISION (WI-02, approved by Owner 2026-11-25): not supported in v1 | OQ-22 |
| String | 2 chars per word, first char in low byte ("12AB" -> D2 = 3231H, D3 = 4241H) | VERIFIED-MANUAL [SLMP §5.2 p.42-44] |
| Long timer LTN/LSTN in 0401 | 4 words per point: current value (2 words), contact/coil word (bit0 coil, bit1 contact), system word; points multiple of 4 | VERIFIED-MANUAL [SLMP §5.2 p.47] |
| LCN write | must be in 2-word units | VERIFIED-MANUAL [SLMP §5.2 p.51] |
| LZ | not with batch/block commands; use 0403/1402/0801 | VERIFIED-MANUAL [MC §8.1 p.69; SLMP §5.2 p.47] |
| Bit-unit head alignment for word-unit access | multiple of 16 required for A-series and FX3; for Q/L/iQ-R/FX5 it appears only as 1-byte end code 58H, i.e. 1E-format, not 3E/4E [QNU-X §5.1.4 p.64; Q-E71 §16.6.1 p.313; L-E71 §16.7.1 p.270; IQR-ETH §3.8 p.472; FX5 §39.1 p.680]; for 3E/4E on Q/L/iQ-R/FX5 not stated | OQ-21; v1 interim rule §5.3 (WI-03) |

**DECISION (WI-02, approved by Owner 2026-11-25): v1 status of multi-word integer and 64-bit types.**

| Type | v1 rule | Label |
|---|---|---|
| Float32 (word device) | M, low word in the lower device No. | VERIFIED-MANUAL [SLMP §5.2 p.42-43] |
| Int32/Uint32 on a dword device (0403/1402) | M | VERIFIED-MANUAL frame encoding (row above) |
| Int32/Uint32 on a word device (0401/1401) | M, REAL word order | NEEDS-HW-TEST (OQ-22); listed in release notes as an assumption until an L3-vendor or L4 log closes OQ-22 |
| Int64/Uint64/Float64 (+Array) | S; rejected at profile validation (§5.3) until OQ-22 closes with an L3-vendor or L4 log; then enabled with the word order the log shows | not supported in v1 |

Options considered: (1) keep all of them M with NEEDS-HW-TEST; (2) move all multi-word integer and 64-bit types to S/L; (3) split as above.

Rationale:
- 64-bit: no manual read documents any 4-word layout, and no documented layout covers four words, so the service would have to guess both the pair order and the order inside each pair. Shipping a guess conflicts with the Owner's rule that nothing is stated without verification. A user can still read the raw words as `Uint16Array` with `length: 4`.
- Int32/Uint32 on word devices: the same two-word pair has a documented REAL layout (low 16 bits in the lower device No.) [SLMP §5.2 p.42-43], and the double-word commands treat a dword as two consecutive words [SLMP §5.2 p.55, 59], with the lower device No. as the low word in the 0403 example [SLMP §5.2 p.56]. The integer order is still an assumption, so it carries NEEDS-HW-TEST and is never described as verified; the L4 list already reads every value type (spec/06 §4), so a wrong order would show there. 32-bit integers in D registers are common in PLC programs, so dropping them would leave v1 unusable for many profiles.
- Int32/Uint32 on dword devices need no word-order choice by the service, because the dword is one numeric field on the wire.

Command exclusions [SLMP §5.2 p.47, 51, 55, 71, 75]: 0401 not LTS/LTC/LSTS/LSTC/LZ; 1401 not LTS/LTC/LTN/LSTS/LSTC/LSTN/LZ; 0403 not LTS/LTC/LSTS/LSTC/LCS/LCC; 0406/1406 not long devices, LZ.

## 4. Device availability per family

| Device group | Q/L (0000/0001) | iQ-R (0002/0003) | FX5 3E (0000/0001) |
|---|---|---|---|
| X, Y, M, L, F, B, D, W, SM, SD, SB, SW, Z, R | yes | yes | yes (X, Y rejected in v1, §5.3 WI-19) |
| TS/TC/TN, STS/STC/STN, CS/CC/CN | yes | yes | yes (retentive as SS/SC/SN) |
| S | models with S | yes | yes |
| V | yes | yes | no |
| DX, DY | yes | yes | no |
| ZR | yes | yes | no |
| LTS/LTC/LTN, LSTS/LSTC/LSTN | no | yes | no |
| LCS/LCC/LCN, LZ | no | yes | listed (OQ-15) |
| RD | no | yes | no |

Cites: Q/L [SLMP §5.2 p.36-37; MC §8.1 p.68]; iQ-R [SLMP §5.2 p.36-37; IQR-APP §22.1 p.374-375]; FX5 [FX5 §38.2 p.625-626]. Device ranges are per CPU model and parameter settings: iQ-R [IQR-APP §22.1-22.2 p.374-377], QnU [QNU-FUND §4.1 p.338-342], L (OQ-16), FX5 (OQ-17).

DECISION: the service does not hold per-model range tables in v1. Out-of-range access is reported by the PLC (C056H, 4031H; spec/05) and surfaced as an error. Rationale: ranges are parameter-dependent on every family.

## 5. EdgeX addressing scheme - DECISION

### 5.1 Device resource attributes

| Attribute | Required | Type | Meaning |
|---|---|---|---|
| `device` | yes | string | Device symbol from §1 (`D`, `M`, `X`, `TN`, `STN`, `LCN`, `ZR`, ...). The long form is accepted for retentive timers; the codec chooses `SS`/`SC`/`SN` for 0000/0001. |
| `address` | yes | string | Head device number in the device's own base as shown in GX Works (`"100"` for D100, `"1F0"` for X1F0). FX5 X/Y: octal as on the PLC [FX5 §38.2 p.625-626 note *3]; rejected at validation in v1 until OQ-11 closes (DECISION WI-19, §5.3), and the octal form stays the attribute format when the rule is lifted. ZR is written in decimal as in the engineering tool [IQR-APP §22.1 p.374-375]; its ASCII wire base is OQ-41. |
| `bit` | no | int 0-15 | Bit within a word device. Only with valueType Bool. |
| `length` | String / arrays | int | String: number of words; array: number of elements. |

Value type mapping:

| EdgeX valueType | Allowed devices | Words | Read / write command |
|---|---|---|---|
| Bool | bit device | - | 0401/1401 bit units, 1 point |
| Bool + `bit` | word device | 1 | 0401 word; **read-only in v1** |
| BoolArray | bit device | - | 0401/1401 bit units, `length` points |
| Int16, Uint16 (+Array) | word device, or bit device (16 points; head a multiple of 16 until OQ-21 closes, §5.3) | 1 | 0401/1401 word units |
| Int32, Uint32, Float32 (+Array) | word device | 2 | 0401/1401 word units; Int32/Uint32 word order NEEDS-HW-TEST (OQ-22, §3) |
| Int32, Uint32 | dword device (LTN, LSTN, LCN, LZ) | 2 | 0403 / 1402 dword |
| Int64, Uint64, Float64 (+Array) | word device | 4 | 0401/1401 word units; **not in v1**: rejected at validation until OQ-22 closes (DECISION WI-02, approved by Owner 2026-11-25, §3) |
| String | word device | `length` | 0401/1401 word units; trailing NUL bytes trimmed on read, padded with NUL on write |

Rationale:
- Symbols and native bases match what the PLC programmer sees in GX Works, so profiles can be written from the PLC program without conversion.
- Bit-in-word write would need read-modify-write, which is not atomic against the PLC scan and no manual documents an atomic alternative; read-only avoids silent races.
- Dword devices go through 0403/1402 because batch commands exclude LZ, 1401 excludes LTN/LSTN, and 1402 is the only write command listed for long timers [SLMP §5.2 p.46, 51; MC §8.1 p.69].
- Scale, offset, mask, min/max stay in standard EdgeX resource properties (SDK transformer), not in attributes.

### 5.2 Example profile fragment

```yaml
deviceResources:
  - name: TankLevel
    properties: { valueType: Float32, readWrite: R }
    attributes: { device: D, address: "200" }
  - name: PumpRun
    properties: { valueType: Bool, readWrite: RW }
    attributes: { device: M, address: "100" }
  - name: Alarm3
    properties: { valueType: Bool, readWrite: R }
    attributes: { device: D, address: "300", bit: 3 }
  - name: BatchId
    properties: { valueType: String, readWrite: RW }
    attributes: { device: D, address: "500", length: 10 }
  - name: InputsLow
    properties: { valueType: Uint16, readWrite: R }
    attributes: { device: X, address: "0" }
```

### 5.3 Validation at profile load (DECISION)

Reject a resource when: `device` unknown; device not available for the configured family (§4); `address` not valid in the device's base; `bit` given for a non-word device or non-Bool type; Bool on word device without `bit`; String/array without `length`; total points over the per-request limit (spec/03 §4); write to S or to a device excluded for 1401/1402; ZR with ASCII data code (until OQ-41 closes); LTS/LTC/LSTS/LSTC in v1 (DECISION: not exposed as separate resources; the manuals give no direct read for them - they are read only as word 3 (b0 coil, b1 contact) of a 4-word LTN/LSTN 0401 read, and written only with 1402 bit units [SLMP §5.2 p.46-47, 55; MC §8.1 p.69]); LCS/LCC/LCN/LZ on iQ-F (until OQ-15 closes); Int64/Uint64/Float64 (+Array) (until OQ-22 closes; DECISION WI-02, approved by Owner 2026-11-25, §3); a bit device read or written in word units (Int16/Uint16 and their arrays on a bit device) whose device number (the `address` converted from its base) is not a multiple of 16 (until OQ-21 closes; rule below); X or Y on the iQ-F family (until OQ-11 closes; DECISION WI-19, approved by Owner 2026-11-25, below).

**DECISION (WI-03): bit-head alignment until OQ-21 closes.** A multiple-of-16 head for word-unit access to bit devices is documented for A-series [MC §8.2 p.87, 93] and FX3 [FX3-ENET p.9-18]; for Q/L/iQ-R/FX5 it appears only as 1-byte end code 58H, i.e. 1E-format, not 3E/4E [QNU-X §5.1.4 p.64; Q-E71 §16.6.1 p.313; L-E71 §16.7.1 p.270; IQR-ETH §3.8 p.472; FX5 §39.1 p.680]; for 3E/4E on Q/L/iQ-R/FX5 it is not documented (OQ-21), and neither is what those PLCs do with a non-aligned head. Options considered: (1) reject a non-aligned head at profile validation; (2) send requests as configured, merge only aligned heads, and let the PLC report an error. Chosen: (1). Rationale: (2) assumes the PLC either serves the non-aligned read correctly or returns an error; if it did neither, the service would publish wrong values with no error, and nothing documented rules that out. (1) only narrows what v1 accepts: the same bits stay readable as Bool/BoolArray (bit units, no alignment question), or from an aligned head. When OQ-21 closes (L3-vendor or L4 log), the rule is lifted or kept by changing this paragraph only; no profile that passes today becomes invalid.

**DECISION (WI-19, approved by Owner 2026-11-25): FX5 X/Y until OQ-11 closes.** Facts from [FX5]:
- The X/Y device number "depends on the communication data code": ASCII code (X, Y OCT) octal; ASCII code (X, Y HEX) and binary code hexadecimal [FX5 §36.1 p.572; §38.2 p.625-626 note *3 (3E); §39.2 p.682 note *3 (1E)]. The data code is the GX Works3 parameter "Communication Data Code" ([Module Parameter] > [Ethernet Port] > [Basic Settings] > [Own Node Settings], or the FX5-ENET / FX5-ENET/IP module parameter) [FX5 §37.1 p.578]; ASCII code (X, Y HEX) needs FX5U/FX5UC firmware 1.040 or later and GX Works3 1.030G or later [FX5 App.13 p.949]. The pages read do not show the option labels of that parameter.
- 1E examples write the numeric value of the octal number: Y100 -> ASCII (X, Y HEX) `00000040`, binary `40H 00H 00H 00H` [FX5 §39.2 p.684-685]; Y45 -> `00000025` / `25H`, Y20 -> `00000010` / `10H` [FX5 §39.2 p.690-691]. This matches FX3 (X377 -> 00FFH) [FX3-ENET p.9-17].
- 3E binary examples write the octal digits unchanged: X20 -> `20H 00H 00H 9CH`, Y160 -> `60H 01H 00H 9DH` (0403) [FX5 §38.2 p.639]; Y27 -> `27H 00H 00H 9DH` (1402) [FX5 §38.2 p.645]; X20 -> `20H`, Y160 -> `60H 01H` (1402 word units) [FX5 §38.2 p.646-647]. The labels are octal (X20 to X37 is one 16-point word, Y160 to Y217 is 32 points). The numeric value would be 10H, 70H and 17H. 3E ASCII (X, Y OCT) examples write the octal digits (X20 `000020`, Y160 `000160`, Y27 `000027`) [FX5 §38.2 p.638, 645-646], which agrees with note *3. No 3E example uses ASCII (X, Y HEX). These 3E examples are the generic SLMP examples, which label the same bytes with hexadecimal X/Y (X20 to X2F, Y160 to Y17F) [SLMP §5.2 p.56-57], relabelled as octal in the FX5 manual; the contradiction may be an editing artefact, which does not settle OQ-11 but is a further reason not to pick a reading (PO review WI-19 F4).
- So for 3E binary the manual contradicts itself (note *3 and the 1E examples against the 3E examples), and 3E binary is the v1 default data code. Unknown until hardware: which 3E binary number the PLC expects, and the 3E ASCII (X, Y HEX) number. Known: the parameter name, and 3E ASCII (X, Y OCT) (note and examples agree).

Options considered: (1) reject X and Y on the iQ-F family at profile validation; (2) accept the octal `address` and send its numeric value (FX3/1E style), marked NEEDS-HW-TEST; (3) accept the octal `address` and send its digits as a hex number (3E example style), marked NEEDS-HW-TEST; (4) accept only the wire number in the attribute, with a documented conversion; (5) accept FX5 X/Y only over ASCII with a protocol property declaring that the PLC is set to ASCII code (X, Y OCT). Chosen: (1). Rationale: each of (2), (3) and (4) is one of the two readings the manual contradicts; if it is the wrong one, X20 is sent as the number of a different input (X10 or X40) that exists on the PLC, so no error comes back and the service publishes another point's value with no warning. (4) also leaves the user to choose the reading the manual does not settle. (5) is the only path the manual documents consistently, but the documented data-code mismatch errors cover ASCII against binary only (C050H, C06FH [FX5 §47.1 p.838-840]; spec/05) and no page read documents an error for (X, Y OCT) against (X, Y HEX); a PLC left on (X, Y HEX) could read `000020` as another input, so a wrong user setting could again publish wrong values silently; it also forces ASCII on the whole connection. Cost of (1): FX5 inputs and outputs are not readable in v1; the PLC program can copy them to M or D devices, which have no numbering question. Lifting: when OQ-11 closes with an L3-vendor answer or an L4 log (spec/06) on an FX5 over 3E binary, (X, Y OCT) and (X, Y HEX), the rejection is removed by changing this paragraph only, and the codec maps the octal `address` to the wire number the log shows; the `address` stays octal as on the PLC (§5.1), so no profile valid today becomes invalid and profiles written after the lift need no other format. The rule applies to X and Y only; other iQ-F devices are unchanged, and Q/L/iQ-R X/Y stay hexadecimal [SLMP §5.2 p.36-38] (§1).

**Where the family rules run.** A profile carries no family; `Family` is a device protocol property (spec/06 §2.1). So the family-dependent rules in this section (§4 availability, LCS/LCC/LCN/LZ on iQ-F, X/Y on iQ-F, ZR with ASCII) are checked whenever a device is bound to a profile: at device validation, add and update, and for every device using a profile when a profile update reaches the driver. A device that fails at validation or add is rejected with the resource name and reason. A profile update cannot be rejected (the SDK caches it before calling the driver, `internal/application/callback.go` `UpdateProfile`), so a bound device that then fails stays registered and every command to it fails with the resource name and reason (**DECISION WI-05 D-6**, REQ-11).

## 6. Request merging (DECISION)

Within one `HandleReadCommands` call, resources on the same device code whose word ranges are contiguous or separated by at most `MaxGap` words (driver config, default 0) are read with one 0401 in word units, split at the per-request limit. Bit-unit and dword reads are not merged in v1. Merging across a non-16-aligned bit-device head waits for OQ-21; until then §5.3 rejects such heads, so every word-unit read of a bit device, merged or not, starts on a multiple of 16.

## 7. 1E devices (`Family=FX3` in v1, REQ-38)

Device field in binary: device number 4 B LE, then device code 2 B LE (two ASCII letters, a 1-letter name padded with 20H): D100 = `64 00 00 00 20 44` [FX3-ADP §7.5.1 p.70; MC §18.4 p.397-398].

### 7.1 FX3U-ENET-ADP device table [FX3-ADP §7.5.1 p.71]

| Device | Kind | Code | FX3S | FX3G/FX3GC | FX3U/FX3UC | Number in profile |
|---|---|---|---|---|---|---|
| X input | bit | 5820H | X000-X017 | X000-X177 | X000-X377 | octal |
| Y output | bit | 5920H | Y000-Y015 | Y000-Y177 | Y000-Y377 | octal |
| M aux. relay | bit | 4D20H | M0-M1535; M8000-M8511 | M0-M7679; M8000-M8511 | M0-M7679; M8000-M8511 | decimal |
| S state | bit | 5320H | S0-S255 | S0-S4095 | S0-S4095 | decimal |
| TS timer contact | bit | 5453H | T0-T137 | T0-T319 | T0-T511 | decimal |
| TN timer current value | word | 544EH | T0-T137 | T0-T319 | T0-T511 | decimal |
| CS counter contact | bit | 4353H | C0-C31; C200-C255 | C0-C199; C200-C255 | C0-C199; C200-C255 | decimal |
| CN counter current value | word (C200-C255: 32-bit) | 434EH | as CS | as CS | as CS | decimal |
| D data register | word | 4420H | D0-D2999; D8000-D8511 | D0-D7999; D8000-D8511 | D0-D7999; D8000-D8511 | decimal |
| R extension register | word | 5220H | not used | R0-R23999 | R0-R32767 | decimal |

- Bit devices: X, Y, M, S, TS, CS; word devices: TN, CN, D, R [FX3-ADP §7.5.1 p.71]. File registers and extension file registers cannot be accessed [FX3-ADP §7.5.1 p.71]. No other device (TC, CC, L, F, B, W, Z ...) is listed, so v1 rejects them for FX3.
- The FX3-ENET manual lists the same codes and FX3G/FX3U ranges [FX3-ENET p.9-17].
- Where MC differs, FX3-ADP governs FX3: MC lists X/Y as hexadecimal and says S is not accessible on non-ACPU targets [MC §18.4 p.397-398].
- Bench CPU is FX3U/FX3UC (15H answer F3H, L4 log 2026-11-26). v1 validates against the FX3U/FX3UC column; selecting the FX3S or FX3G column is deferred to REQ-20 (open-questions C-18).

### 7.2 Device numbers on the wire

| Rule | Example | Cite |
|---|---|---|
| X/Y are numbered in octal; the wire carries the numeric value | X377 = 00FFH, X017 = 000FH; Y005 = 05H; Y020 = 10H | [FX3-ADP §7.5.1 p.71 (number column); §7.5.4 p.76; §7.5.7 p.87] |
| Other devices are decimal; the wire carries the numeric value | D100 = 64H; M8000 = D8000 = 1F40H; C200 = C8H | [FX3-ADP §7.5.1 p.70-71] |

The `address` attribute (§5.1) for FX3 X/Y is octal and must contain only digits 0-7 (DECISION; `X18` is rejected, not read as decimal).

### 7.3 Data encoding (binary)

| Data | Encoding | Cite |
|---|---|---|
| Bit units (00H, 02H) | 4 bits per point, first point in the upper nibble; odd count padded with a 0 nibble | [FX3-ADP §7.3.4 p.66; §7.5.2 p.72; §7.5.3 p.74] |
| Word units, word device | 2 B per point, low byte first | [FX3-ADP §7.3.4 p.67] |
| Word units, bit device | 2 B per 16 points, low byte first; b0 of the first byte = head device | [FX3-ADP §7.3.4 p.66; §7.5.5 p.78 (Y000-Y017 = `9D 22`)] |
| CN200-CN255 | 2 points per counter: low word, then high word, each low byte first | [FX3-ADP §7.5.5 p.80] |
| 32-bit values in two D/R words | low word in the lower device number: Float32 0.75 stored in D0-D1 reads D0 = 0000H, D1 = 3F40H; string "12AB" in D2-D3 reads 3231H, 4241H | [FX3-ADP §7.3.4 p.67] (settles the OQ-22 word order for FX3 only; NEEDS-HW-TEST until WI-24) |

### 7.4 Request rules for FX3 (validation at profile load, DECISION)

| Rule | Basis |
|---|---|
| A request never spans D7999/D8000, M7679/M8000 or C199/C200 | D and C: [FX3-ADP §7.5.1 p.71 *1, *2; §7.4 p.68 *3]; M: the numbers between the two M ranges do not exist [FX3-ADP §7.5.1 p.71]; end code for D: 57H (L4 log 2026-11-26), for C and M: OQ-49 |
| Word-unit access of a bit device starts at a multiple of 16 (X/Y: octal 000, 020, 040 ...; M8000 + 16k) | [FX3-ADP §7.4 p.68 *1; §7.5.1 p.71; FX3-ENET p.9-18] |
| CN200-CN255 read/write as 2 points per counter, even count; resource value type Int32/Uint32 | [FX3-ADP §7.5.5 p.80; §7.5.6 p.84] |
| Bit units (00H/02H) only on bit devices; word devices only with 01H/03H | 58H "word device designated in a command for bit devices" [FX3-ADP §10.3.2 p.160] |
| Point limits | spec/03 §6 |
| Resources on M8000-M8511 and D8000-D8511 must be read-only in v1 | the special ranges mix read-only, write-only and system areas and a write outside the write-enabled range may cause a PLC error [FX3-ADP §7.5.1 p.71] |

Request merging (§6) for FX3 merges only inside one segment and inside the spec/03 §6 limits.

### 7.5 FX5 1E (reference; not in v1)

FX5 1E fixed ranges: X/Y 0-377, M 0-7679, S 0-4095, D 0-7999, TS/TN 0-511, CS/CN 0-255, R 0-32767, with SM8000-8511 via M8000-8511 and SD8000-8511 via D8000-8511; X/Y numbers are hexadecimal in binary code [FX5 §39.2 p.682]. FX5 forbids specification across C199/C200 [FX5 §39.1 p.680].
