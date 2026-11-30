# Spec 01 - Supported PLCs and connectivity

Source evidence: research/03 (primary), research/01 §5, research/04 §5-9. Citations normalised to printed pages (see references.md).

## 1. Common facts (all families)

| Fact | Status | Cite |
|---|---|---|
| SLMP messages are the MC protocol QnA-compatible 3E / 4E frames; 4E adds a serial No. to the subheader | VERIFIED-MANUAL | [SLMP §2.1 p.10] |
| MC protocol Ethernet frames: 4E, 3E (QnA-compatible), 1E (A-compatible), each in ASCII or binary | VERIFIED-MANUAL | [MC §5.1 p.40] |
| Station-number extension frame exists only for CC-Link IE TSN (binary) | VERIFIED-MANUAL | [SLMP §2.1 p.10] |
| Frame support per module is defined in each module manual, not in SLMP | VERIFIED-MANUAL | [SLMP §2.2 p.10] |
| Access to other stations is possible through an Ethernet-equipped module, up to 7 relay stations; not through a CPU built-in Ethernet port | VERIFIED-MANUAL | [SLMP §2.3 p.11-13; IQR-ETH §1.2 p.31] |
| Request/response is half-duplex unless 4E serial Nos. are used (see spec/05 §4) | VERIFIED-MANUAL | [FX5 §36.3 p.573; FX3-ADP §7.2.2 p.54; SLMP §3.3 p.16] |

## 2. Support matrix

"n/c" = not confirmed in the manuals read (OQ given where relevant).

| Family / module | Frames (server) | Codes | TCP/UDP | PLC port range for MC/SLMP | Max connections | Write in RUN setting | Remote password | Alive check | Other-station routing |
|---|---|---|---|---|---|---|---|---|---|
| iQ-R CPU built-in port (RnCPU) | SLMP 3E/4E generic; per-module list OQ-02 | Binary (default) / ASCII | Both, per connection | SLMP connection port 1-4999, 5010-65534; auto-open UDP 5005 (can disable); 5001/5006 UDP, 5007 TCP for MELSOFT | 16 [IQR-START §2.1 p.34] | "Enable/Disable Online Change": Disable All (SLMP) default / Enable All (SLMP) | Yes | KeepAlive (TCP) / PING (UDP) / none; 600 s / 10 s / 3 resends defaults | No |
| iQ-R RJ71EN71 | as above | as above | Both | as above | 128 (16 in Q-compatible mode) [IQR-START §2.1 p.34]; per-port use OQ-23 | as above, also applies to other stations | Yes | as above | Yes; via P1/P2 needs firmware "18" or later |
| iQ-R RnENCPU network part | as above | as above | Both | as above | 64 [IQR-START §2.1 p.34] | as above | Yes | as above | Yes (network part only) |
| Q QnUDE(H) built-in | 3E; 1E if serial >= 13102; no 4E | Binary / ASCII | Both | 1025-4999, 5010-65534 (5000-5009 system) | 16 shared (socket, MELSOFT, MC, predefined protocol) + 1 FTP | "Enable online change (FTP, MC Protocol)"; off -> NAK | Yes | KeepAlive fixed 5 s / 5 s / 45 s | No (connected CPU only) |
| Q QnUDV / QnUDPV built-in | 3E; 4E if serial >= 18052; 1E n/c | Binary / ASCII | Both | as QnUDE | as QnUDE | as QnUDE | Yes | as QnUDE | No |
| Q QJ71E71-100 / -B5 / -B2 | 4E (from function version D, serial 07082), 3E, 1E | Binary (default) / ASCII | Both | 1025-4999, 5003-65534; 5000 auto-open UDP (changeable), 5001/5002 MELSOFT | 16 | "Enable Online Change" (b6 of buffer memory 1FH) | Yes | Existence confirmation: KeepAlive or PING; defaults OQ-27 | Yes (1E cannot be used to access MELSECNET/H remote I/O stations [Q-E71 p.73]) |
| L LnCPU built-in (L02/L06/L26) | 3E only | Binary / ASCII | Both | 1025-4999, 5010-65534 | 16 + 1 FTP | "Enable online change (FTP, MC Protocol)" | Yes | KeepAlive 5 s / 5 s / 45 s | No |
| L LJ71E71-100 | 4E, 3E, 1E | Binary / ASCII | Both | 1025-4999, 5003-65534; 5000-5002 reserved | 16 | "Enable Online Change" | Yes | PING or KeepAlive | Yes |
| iQ-F FX5U / FX5UC built-in | 3E; 1E from CPU FW 1.210; no 4E server | Binary / ASCII (X,Y OCT) / ASCII (X,Y HEX, FW 1.040+) | Both | 1-5548, 5570-65534 (5549-5569 system; OQ-25) | 8 (first MELSOFT not counted) | setting not located (OQ-24) | Yes | KeepAlive 5 s / 5 s / 45 s | No |
| iQ-F FX5UJ built-in | 3E; 1E from FW 1.030 | as FX5U | Both | as FX5U | 8 | OQ-24 | Yes | as FX5U | No |
| iQ-F FX5S built-in | 3E; 1E from first version | as FX5U | Both | as FX5U | 8 | OQ-24 | Yes | as FX5U | No |
| iQ-F FX5-ENET | 3E, 1E | as FX5U | Both | as FX5U | 32 | OQ-24 | Yes | as FX5U | No |
| FX3U-ENET-ADP (FX3S/3G/3GC/3U/3UC) - **v1 (REQ-38): 1E binary over TCP, 00H-03H** | 1E subset only: 00H-05H, 13H-16H; 3E/4E rejected with end code 50H (L4 log 2026-11-26) | Binary / ASCII (one per module) | Both | 1025-5548, 5560-65534 (conflict C-11) | 4 | OQ-26 | none described in FX3-ADP (OQ-26) | KeepAlive 5 s / 5 s / 45 s | No: PC No. fixed FFH; 01H answered 5BH/10H (L4 log 2026-11-26) |
| FX3U-ENET-L | 1E | Binary / ASCII | Both | 1025-5548, 5552-65534 | 4 | OQ-26 | OQ-26 | Ping or KeepAlive (BFM) | OQ-26 |
| FX3U-ENET | 1E | Binary / ASCII | Both | 1025-5548, 5552-65534 | 8 | OQ-26 | OQ-26 | Ping or KeepAlive (BFM) | OQ-26 |
| MELSEC-A / AnS Ethernet modules | 1E | n/c | n/c | n/c | n/c | n/c | n/c | n/c | n/c (OQ-28) |
| Serial C24 (QJ71C24N, LJ71C24, RJ71C24), FX5 serial | 4C/3C/2C/1C | - | n/a | n/a | n/a | C24 setting | n/c | n/a | multidrop (OQ-28) |

Citations by row:
- iQ-R: protocol list, connections, existence confirmation [IQR-ETH §2.2 p.322-326]; online change default and data code default [IQR-ETH §2.2 p.322-323]; SLMP connection port range [IQR-ETH §2.2 p.325]; MELSOFT and auto-open UDP ports [IQR-ETH §2.2 p.327]; alive timers [IQR-ETH §2.3 p.396]; remote password [IQR-ETH §1.13 p.180]; routing and RJ71EN71 FW 18 [IQR-ETH §1.2 p.31]; connection counts [IQR-START §2.1 p.34].
- QnU: 16 connections + FTP [QNU-X §2 p.22]; data code, online change, ports [QNU-X §5.1.1 p.52-53]; frames and timer note [QNU-X §5.1.3 p.59]; KeepAlive [QNU-Y §3.6 p.46]; remote password [QNU-Y §10.3 p.169].
- QJ71E71: 16 connections [Q-E71 §3.2 p.29]; frames [Q-E71 p.106]; 1E limits [Q-E71 p.73]; operation settings [Q-E71 p.87]; buffer memory bits [Q-E71 p.39]; ports [Q-E71 p.89; App.2 p.352]; alive check [Q-E71 §14.8 p.236]; remote password [Q-E71 §14.4 p.203]; 4E version [Q-E71 App. p.354].
- L CPU: [L-ETH §2 p.20; §5.1 p.36-37, 40; KeepAlive p.29].
- LJ71E71: [L-E71 p.27, 67, 69, 86, 181, 194].
- FX5: connections and KeepAlive [FX5 §2.1 p.27-29]; server frames, codes [FX5 §6.1 p.100; §36.1 p.572]; ports [FX5 §6.2 p.103-104]; firmware [FX5 App.13 p.947-951]; remote password [FX5 §13.2 p.245-246]; no other station [FX5 §36.2 p.573].
- FX3: ADP [FX3-ADP §6.6 p.45-46; §6.11 p.49-50; §6.12 p.51; §7 p.53; commands §7.4 p.68; data code §7.3 p.56; PC No. §7.3.3 p.60; 50H §10.3.2 p.160; no remote-password text: full-text search of jy997d45801h for "password", 2026-11-26]; ENET-L [FX3-ENETL p.1-7, p.3-9, p.5-18, p.8-1, p.9-1]; ENET [FX3-ENET p.1-7, p.5-18, p.8-1, p.9-1].
- Legacy A: [IQR-ETH §2.2 p.326-328 external device table]. Serial: [MC §4.1 p.28; FX5 §18.4 p.322].

## 3. v1 support scope - DECISION

| Item | v1 | Rationale |
|---|---|---|
| Families | iQ-R (CPU built-in, RJ71EN71, RnENCPU), Q (QnU built-in, QJ71E71-100), L (LnCPU built-in, LJ71E71-100), iQ-F (FX5U/UC/UJ/S built-in, FX5-ENET) | All serve 3E over TCP/UDP; one codec covers them |
| FX3 (REQ-38, Owner decision 2026-11-26) | FX3U-ENET-ADP on FX3S/FX3G/FX3GC/FX3U/FX3UC; `Family=FX3`, 1E binary over TCP, commands 00H-03H; FX3U/FX3UC device ranges (spec/04 §7) | The only L4 bench is an FX3U + FX3U-ENET-ADP that answers 1E only; separate codec `melsec/mc1e` (design/mc1e-codec.md) |
| Frames | 3E (default) and 4E; binary (default) and ASCII | 3E is the only frame common to every v1 module. 4E gives response matching by serial No.; offered only where the module supports it (QJ71E71/LJ71E71, QnUDV serial >= 18052, iQ-R per OQ-02); on Q/L the module is named by the `Module` protocol property (DECISION below, WI-01, approved by Owner 2026-11-25). ASCII is a PLC-side setting the integrator may not be allowed to change, and the manuals give ASCII test vectors |
| 1E frame | v1 only for `Family=FX3` (FX3U-ENET-ADP), binary, TCP, 00H-03H (REQ-38). ASCII, UDP, other 1E commands and FX3U-ENET/-L, E71, FX5 1E stay out (REQ-20) | Bench-driven scope; FX3U-ENET/-L are untested and use BFM-based settings (OQ-26) |
| Serial (C24, FX5 serial 1C-4C), CC-Link IE TSN extension frame | Out of scope | Not Ethernet / not PLC-direct |
| Transport | TCP (default) and UDP | Both documented for every v1 module; TCP recommended where the manuals advise it (remote password auto-lock, multiple clients on one port) |
| Access route | Network No., station No., module I/O No., multidrop No. configurable per device; default own station (00 / FF / 03FF / 00) | Fields are plain bytes; supporting them costs nothing. v1 acceptance tests cover own station only; other-station access is "supported, not validated" |
| Remote password | Unlock on connect, lock on graceful close | Needed where the customer has enabled it; documented commands 1630/1631 |
| Write in RUN | Supported if the PLC allows it; service does not change PLC settings | Setting is PLC-side (guides/plc-setup.md) |
| Remote RUN/STOP/RESET, latch clear, clear error | Not in v1 | Plant-safety impact; not needed for data acquisition |
| Device extension (U\G buffer memory, J\ link direct, CPU buffer, indirect) | Not in v1 | Binary layout not fully confirmed (OQ-05, OQ-06) |

Out of v1 families are rejected at device add with a clear error (spec/06 REQ-04).

**DECISION (WI-01, approved by Owner 2026-11-25): module identification.** `Family` alone does not tell the service whether 4E is served: `Q` covers the QnUDE(H) built-in port (no 4E) and QJ71E71 (4E), `L` covers the LnCPU built-in port (3E only) and LJ71E71 (4E) (§2; [QNU-X §5.1.3 p.59; Q-E71 App. p.354; L-ETH p.40; L-E71 p.86]). An optional `Module` protocol property (`QnUDE`, `QnUDV`, `QJ71E71` for Q; `LCPU`, `LJ71E71` for L) is required only when `Frame=4E` is set on Q/L, and device add rejects 4E on a module without documented 4E support. 4E on iQ-F is always rejected [FX5 §2.1 p.27 (CPU built-in), p.29 (FX5-ENET); §6 p.100]; 4E on iQ-R is accepted and flagged NEEDS-HW-TEST (OQ-02). Rationale: what a 3E-only port does with a 4E request is not documented (OQ-02, OQ-07, design gap G-C), so letting the PLC reject it would rest on undocumented behaviour; 3E stays the default, so 3E users set nothing new. Full rule table and options: spec/06 §2.1.
