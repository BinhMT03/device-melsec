# device-melsec documentation

## For users

| Document | Content |
|---|---|
| [guides/user-guide.md](guides/user-guide.md) | Supported PLCs, build and run, protocol properties, profile attributes, samples, REST/MessageBus/NATS, OperatingState, remote password |
| [guides/plc-setup.md](guides/plc-setup.md) | What to configure on the PLC for each family (GX Works2 / GX Works3) |
| [testing.md](testing.md) | Test levels, functional test description, how to run the tests, results for each release, what is not verified |

## Technical reference

| Document | Content |
|---|---|
| [spec/01-supported-plcs.md](spec/01-supported-plcs.md) | Support matrix per family and module |
| [spec/02-frame-format.md](spec/02-frame-format.md) | 3E / 4E / 1E request, response and error layouts; binary vs ASCII; monitoring timer |
| [spec/03-commands.md](spec/03-commands.md) | Commands and subcommands, request layouts, point limits |
| [spec/04-devices-and-addressing.md](spec/04-devices-and-addressing.md) | Device codes, number bases, data encoding, devices per family, EdgeX attribute scheme |
| [spec/05-errors-and-behaviour.md](spec/05-errors-and-behaviour.md) | End codes, client actions, timeouts, connections, remote password, write in RUN |
| [spec/06-service-requirements.md](spec/06-service-requirements.md) | Requirements (REQ-xx) of the service |
| [design/driver.md](design/driver.md) | Client and driver design: sessions, retries, read merging, OperatingState |
| [design/plc-simulator.md](design/plc-simulator.md) | SLMP codec and simulator design, simulator rules S-01 to S-29 |
| [design/mc1e-codec.md](design/mc1e-codec.md) | 1E codec and `fx3` simulator preset, rules S-30 to S-41 |
| [references.md](references.md) | The official Mitsubishi Electric manuals used, with citation tags and download links |

## Conventions

- Citations use the format `[TAG §section p.N]`. Tags are defined in [references.md](references.md); for example, `SLMP` stands for SH(NA)-080956ENG rev N. `p.N` is the printed page number. The PDF page offset of each manual is listed in references.md.
- Status labels used in the spec:

| Status | Meaning |
|---|---|
| VERIFIED-MANUAL | Stated in an official manual; a citation is given |
| NEEDS-SIM-TEST | The manual is silent or ambiguous; settled against a simulator |
| NEEDS-HW-TEST | Can be settled only on a real PLC or module |
| OPEN | Not settled yet |
| DECISION | A design choice made by this project, not a protocol fact |

- `OQ-xx` marks an open question about PLC behaviour that the manuals do not answer. `SIM-CHOICE` in the simulator code marks behaviour chosen for the simulator; it is not PLC behaviour.
