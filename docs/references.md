# References - official manuals used

The official Mitsubishi Electric manuals that the protocol facts in this project come from. All URLs were checked on 2026-11-23 or 2026-11-25 and returned `application/pdf` from `dl.mitsubishielectric.com`. Some manuals may have newer revisions.

"Offset" = PDF page index minus printed page number, checked on the cited pages.

| Tag | Title | Manual no. | Rev (date) | Offset | Official URL | Used for |
|---|---|---|---|---|---|---|
| SLMP | SLMP Reference Manual | SH(NA)-080956ENG | N (Oct 2025) | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh080956eng/sh080956engn.pdf | Frame layouts 3E/4E, commands, device codes, data encoding, pipelining limits, remote password, monitoring timer |
| MC | MELSEC Communication Protocol Reference Manual | SH(NA)-080008 | AB (May 2022) | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh080008/sh080008ab.pdf | MC protocol frames incl. 1E, device code list, per-target point limits (App.5), end code, remote password |
| FX5 | MELSEC iQ-F FX5 User's Manual (Communication) | SH(NA)-082625ENG | K (Oct 2026) | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plcf/sh082625eng/sh082625engk.pdf | FX5 SLMP server (3E/1E), FX5 command list and limits, device ranges, error codes, setup, firmware versions |
| IQR-ETH | MELSEC iQ-R Ethernet User's Manual (Application) | SH(NA)-081257ENG | AD (Oct 2024) | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh081257eng/sh081257engad.pdf | iQ-R SLMP setup, timers, KeepAlive, module error codes, remote password lockout |
| IQR-START | MELSEC iQ-R Ethernet/CC-Link IE User's Manual (Startup) | SH(NA)-081256ENG | Z | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh081256eng/sh081256engz.pdf | iQ-R Ethernet performance specification (connections) |
| IQR-APP | MELSEC iQ-R CPU Module User's Manual (Application) | SH(NA)-081264ENG | AR (Oct 2025) | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh081264eng/sh081264engar.pdf | iQ-R device list, default/max device ranges |
| IQR-CPU | MELSEC iQ-R CPU Module User's Manual (R00CPU/R01CPU/R02CPU) | SH(NA)-082488ENG | F (Apr 2025) | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh082488eng/sh082488engf.pdf | CPU error codes 4000H-4FFFH, service processing (END) settings |
| QNU-X | QnUCPU User's Manual (Communication via Built-in Ethernet Port) | SH(NA)-080811ENG | X | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh080811eng/sh080811engx.pdf | QnU frames availability, setup, connections) |
| QNU-Y | same title | SH(NA)-080811ENG | Y (May 2026) | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh080811eng/sh080811engy.pdf | QnU end codes (3E and 1E), KeepAlive, remote password. Page numbers differ from rev X by about +1 in ch.3 (X p.45 = Y p.46). |
| QNU-FUND | QnUCPU User's Manual (Function Explanation, Program Fundamentals) | SH(NA)-080807ENG | AF (May 2026) | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh080807eng/sh080807engaf.pdf | QnU device ranges |
| Q-E71 | Q Corresponding Ethernet Interface Module User's Manual (Basic) | SH(NA)-080009 | X | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh080009/sh080009x.pdf | QJ71E71-100/-B5/-B2 frames, ports, connections, setup |
| L-ETH | MELSEC-L CPU Module User's Manual (Built-In Ethernet Function) | SH(NA)-080891ENG | S | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh080891eng/sh080891engs.pdf | L CPU built-in port frames, setup, access range |
| L-E71 | MELSEC-L Ethernet Interface Module User's Manual (Basic) | SH(NA)-081105ENG | G | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh081105eng/sh081105engg.pdf | LJ71E71-100 frames, ports, setup |
| FX3-ADP | FX3U-ENET-ADP User's Manual | JY997D45801 | H (Dec 2021) | +6 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc_fx/jy997d45801/jy997d45801h.pdf | FX3 Ethernet adapter, 1E subset, device ranges |
| FX3-ENET | FX3U-ENET User's Manual | JY997D18101 | H (Aug 2020) | chapter-page | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc_fx/jy997d18101/jy997d18101h.pdf | FX3U-ENET 1E, device codes/ranges |
| FX3-ENETL | FX3U-ENET-L User's Manual | JY997D38001 | F | chapter-page | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc_fx/jy997d38001/jy997d38001f.pdf | FX3U-ENET-L connections, BFM settings |
| MIRROR | MELSOFT Mirror Operating Manual (SW1DND-LCS) | SH(NA)-082701ENG | C (Mar 2026) | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/mirror/sh082701eng/sh082701engc.pdf | vendor simulator with an SLMP server (Ch.11), SLMP-capable CPUs, frames/codes/protocols, command list, function list (App.1), licence/trial limits |
| GXW3 | GX Works3 Operating Manual | SH(NA)-081215ENG | AV (Oct 2026) | +2 | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh081215eng/sh081215engav.pdf | GX Simulator3 simulation chapter (Ch.11) and functions supported by simulation (App.11) |
| GXW2 | GX Works2 Version 1 Operating Manual (Common) | SH(NA)-080779ENG | AT (Apr 2026) | chapter-page (App-23 = PDF 929, 18-5 = PDF 693) | https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh080779eng/sh080779engat.pdf | GX Simulator2 supported CPU functions and parameters (App.2) |

Note on URLs: FX3 manuals are under `/plc_fx/`, not `/plc/`. FX5 manuals are under `dl.mitsubishielectric.com/.../plcf/`.

Not used: CLPA documents; MX Component manuals (no official PDF URL found, not read); FX5 Communication rev J (downloaded, not cited); any non-Mitsubishi source.

## Licence / copyright note

Manuals are copyright Mitsubishi Electric. The docs paraphrase and tabulate facts with citations; do not paste manual prose or figures into this repository.
