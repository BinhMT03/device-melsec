# PLC setup guide (MC protocol / SLMP server)

What must be set on the PLC so that the service can connect. Steps are paraphrased from the cited manuals; menu names are as printed there. Values the service needs afterwards are listed at the end of each section and map to the device protocol properties in spec/06 §2.

General rules for all families:
- Match the service's `DataCode` (binary/ASCII) and `Transport` (TCP/UDP) to the PLC setting; a mismatch gives no response or C06FH logged in the PLC (spec/05 §1).
- Writing parameters only takes effect after power-cycle or reset of the CPU/module.
- If the service must write while the CPU is in RUN, enable the family's online-change / write-in-RUN setting (spec/05 §10).
- Each EdgeX device uses one connection slot on the PLC (spec/01 §2 limits).

## 1. MELSEC iQ-R (GX Works3) - CPU built-in port, RJ71EN71, RnENCPU

1. Module parameter > Ethernet port > Basic Settings > Own Node Settings: set IP address, "Communication Data Code" (Binary default / ASCII), and "Enable/Disable Online Change" = "Enable All (SLMP)" if writes in RUN are needed (default "Disable All (SLMP)") [IQR-ETH §2.2 p.322-323].
2. RJ71EN71 / RnENCPU network part only: enable "Communications by Network No./Station No." when SLMP to other stations is wanted; not available on the built-in port [IQR-ETH §2.2 p.322-323; §1.2 p.31].
3. External Device Configuration: add "SLMP Connection Module", choose TCP or UDP, set "Port No." (1-4999, 5010-65534). Opening method "Do Not Open by Program" lets the service open the connection without ladder; "Open by Program" stops communication while the CPU is in STOP. Choose Existence Confirmation (KeepAlive for TCP). Number connections from No.1; use a "MELSOFT Connection Module" placeholder to skip numbers [IQR-ETH §1.2 p.32-33; §2.2 p.322-326].
4. Alternative without connection settings: the auto-open UDP port (default 5005) accepts SLMP once initial processing completes; one request is served at a time [IQR-ETH §1.2 p.33; §2.2 p.327].
5. Write parameters, reset or power-cycle; confirm initial status (Un\G1900024.0) is ON [IQR-ETH §1.2 p.32].
6. Optional remote password: if the connection is a check target, configure the same password in the service secret store (6-32 chars) [IQR-ETH §1.2 p.32; §1.13 p.180-182; SLMP §5.7 p.142].
7. Optional timers (Application Settings > Timer Settings): alive check 600 s / 10 s / 3 resends, TCP resend 10 s, response monitoring 30 s defaults [IQR-ETH §2.3 p.396].
8. Optional: CPU parameter "Device/label access service processing setting" to trade scan time for response time [IQR-CPU §6.2 p.75-77].

Service needs: IP, port, TCP/UDP, data code, `Family=iQ-R`, password secret if used.

## 2. MELSEC-Q built-in Ethernet (QnUDE(H), QnUDV/QnUDPV; GX Works2)

1. PLC Parameter > Built-in Ethernet Port Setting: IP address, communication data code (Binary/ASCII), tick "Enable online change (FTP, MC Protocol)" for writes in RUN (otherwise writes in RUN are refused) [QNU-X §5.1.1 p.52-53].
2. Open Setting (or Ethernet Conf. on QnUDV/QnUDPV): Protocol TCP/UDP, Open System "MC Protocol", host station port 1025-4999 or 5010-65534 [QNU-X §5.1.1 p.53; §5.1.3 p.59].
3. Write parameters and reset/power-cycle. The 16 connections are shared with socket, MELSOFT and predefined protocol; FTP has one more [QNU-X §2 p.22].
4. Frame choice: 3E always; 4E only on QnUDV/QnUDPV and Universal Process CPU with serial >= 18052; the monitoring timer is ignored [QNU-X §5.1.3 p.59].
5. With UDP, use one client per host port; for several clients on one port use TCP [QNU-X §5.1.3 p.59].
6. Optional remote password (4 chars) [QNU-Y §10.3 p.169; SLMP §5.7 p.142].

Service needs: IP, port, TCP/UDP, data code, `Family=Q`, `Frame=3E` (or 4E as above).

## 3. MELSEC-Q QJ71E71-100 / -B5 / -B2 (GX Works2)

1. Network parameter > Ethernet Operation Setting: communication data code, "Enable Online Change", TCP existence confirmation (KeepAlive or Ping), IP address. Same flags are bits b1, b4, b6 of buffer memory 1FH [Q-E71 p.39, p.87].
2. Open Setting: TCP Unpassive or Fullpassive, or UDP; host port 1025-4999 or 5003-65534. UDP can also use the auto-open UDP port (default 5000) [Q-E71 p.89; App.2 p.352].
3. Open/close is done by the external device (passive open) [Q-E71 p.73-78].
4. Use 3E/4E for remote I/O station access (1E cannot) [Q-E71 p.73]. 4E needs function version D / serial 07082 or later [Q-E71 App. p.354].
5. Routing to other networks: OQ-29.

Service needs: as §2 plus access route fields if other stations are accessed.

## 4. MELSEC-L built-in (L02/L06/L26, GX Works2)

Same as §2: PLC Parameter > Built-in Ethernet Port Setting (data code, "Enable online change (FTP, MC Protocol)"), Open Setting with MC protocol, port 1025-4999 / 5010-65534. Only 3E; only the connected CPU is reachable; UDP rules as §2 step 5 [L-ETH §5.1 p.36-40].

## 5. MELSEC-L LJ71E71-100 (GX Works2)

Same as §3: Ethernet operation setting, ports 1025-4999 / 5003-65534 (5000-5002 reserved) [L-E71 p.67-69; App.2].

## 6. MELSEC iQ-F FX5 (GX Works3) - FX5U/UC/UJ/S built-in, FX5-ENET

1. Module Parameter > Ethernet Port > Basic Settings > Own Node Settings: IP address (defaults CPU 192.168.3.250, FX5-ENET 192.168.3.251) and "Communication Data Code" [FX5 §6.2 p.103; §2.1 p.27, 29].
2. External Device Configuration > Detailed Setting: add "SLMP Connection Module", select TCP or UDP, set host port (1-5548, 5570-65534; 5549-5569 are used by the system); for UDP on the CPU module also set the IP address of the target device [FX5 §6.2 p.103-104].
3. Write, then power OFF/ON or reset; check SD10683.b0 = ON. No program needed for open/close [FX5 §6 p.100].
4. Optional remote password (6-32 single-byte characters [FX5 §13.2 p.246]): unlock before SLMP; UDP auto-locks after 10 min idle, TCP auto-locks on close; TCP preferred [FX5 §13.2 p.245-248].
5. Firmware: SLMP over FX5-ENET needs FX5U/UC 1.240 / FX5UJ 1.010 and FX5-ENET 1.100 (footnote: FX5-ENET serial No. 234**** and above); ASCII (X,Y HEX) needs FX5U/UC 1.040 [FX5 App.13 p.947-951].
6. Limits: 8 connections on the CPU port, 32 on FX5-ENET [FX5 §2.1 p.27, 29]. Write-in-RUN setting: OQ-24.

Service needs: IP, port, TCP/UDP, data code, `Family=iQ-F`, `Frame=3E` (FX5 serves no 4E), `MonitoringTimer=0` on the CPU port (the manual says to specify 0000H for the CPU module [FX5 §37.1 p.587]).

## 7. Not in v1 (for reference)

FX3U-ENET-ADP / FX3U-ENET-L / FX3U-ENET (1E only): operational settings (IP, data code), open settings with "MC protocol", host port 1025-5548 or 5560-65534 (ADP) / 5552-65534 (ENET, ENET-L), write to PLC and power-cycle; MC works when unit-ready and open-complete flags are ON [FX3-ADP §6.6 p.45-46; §6.11 p.49-50; §7.2.4-7.2.5 p.55-56; FX3-ENETL p.3-9].
