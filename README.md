# FANUC FOCAS2 Ethernet Diagnostic Starter (.NET 8 C# P/Invoke + TCP 8193 Preflight)

A clean-room, **read-only** `.NET 8` command-line diagnostic tool and PowerShell preflight script for verifying Ethernet data collection on **FANUC 0i-D, 0i-F, 30i, 31i, and 32i** CNC controls over **TCP port `8193`**.

Built for manufacturing engineers, MES integrators, and IIoT developers who want to separate **network/firewall problems**, **32-bit vs. 64-bit `FWLIB*.dll` bitness traps**, and **FOCAS handle lifecycle bugs** in under two minutes — before writing a full collector service.

> **Strict License & IP Notice (Bring Your Own FANUC DLLs)**
> This repository is 100% original MIT-licensed C# and PowerShell code. It contains **zero** proprietary FANUC binaries (`FWLIB32.dll`, `FWLIB64.dll`, `fwlibe1.dll`, `fwlibe64.dll`) and **zero** proprietary FANUC C/C++ header files (`fwlib32.h`, `fwlib64.h`). Obtain the official FOCAS2 (`A02B-0207-K737`) runtime libraries from FANUC or your machine tool builder and drop them into your local runtime folder (`.gitignore` blocks `*.dll` and `fwlib*.h` from ever being committed).

---

## What It Tests (Read-Only L1 Telemetry)

1. **Stage 1 — Zero-DLL TCP `8193` Socket Preflight**: Measures raw TCP handshake reachability and millisecond RTT to the CNC's Embedded Ethernet / Fast Ethernet port before touching P/Invoke.
2. **Stage 2 — PE Header Bitness & Companion DLL Check**: Inspects the PE COFF header (`0x8664` x64 vs. `0x014C` x86) of your local `FWLIB64.dll` / `FWLIB32.dll` and verifies that the required TCP transport companion DLL (`fwlibe64.dll` or `fwlibe1.dll`) is present in the same folder.
3. **Stage 3 — Safe Read-Only FOCAS2 Snapshot**:
   - `cnc_allclibhndl3` — Allocates an Ethernet library handle with explicit timeout.
   - `cnc_statinfo` (`ODBST`) — Reads active CNC mode (`MEM`, `MDI`, `EDIT`, `HANDLE`, `JOG`, `REMOTE`), cycle run status (`START`, `HOLD`, `STOP`, `RESET`), E-Stop state, and alarm summary flag.
   - `cnc_acts` (`ODBACT`) — Reads actual rotational speed (RPM) of the active spindle.
   - `cnc_rdalmmsg2` (`ODBALMMSG2`) — Reads active CNC alarm numbers, axis indices, and `MsgLen`-bounded alarm text across all categories (`type = -1`).
   - `cnc_freelibhndl` — **Always** releases the handle inside a `finally` block so half-open sockets never exhaust the CNC's concurrent connection limit.

---

## Quick Start

### 1. Enable FOCAS2 Ethernet on the FANUC Control
On the CNC panel (`SYSTEM` → `EMBED PORT` or `ETHPRM` / Fast Ethernet board):
- Set a static IPv4 address and subnet mask reachable from your engineering PC.
- Under **FOCAS2 / Ethernet**, set TCP Port = **`8193`** and Timeout = `10`–`30` seconds.

### 2. Run the Zero-DLL Shop-Floor Preflight (No FANUC DLLs Needed)

Using PowerShell on any Windows laptop:
```powershell
.\preflight-check.ps1 -Ip 192.168.1.100 -Port 8193
```

Or via `.NET 8+` CLI on Windows, Linux, or macOS:
```bash
dotnet run -- 192.168.1.100 --preflight-only
```

### 3. Drop In Your Licensed FANUC FOCAS2 Runtime DLLs

Match the DLL set to your `.NET` process architecture — **mixing 32-bit and 64-bit DLLs is the #1 cause of `BadImageFormatException` and `EW_NODLL (-15)`**:

| .NET Process Architecture | Primary Library | Required TCP Companion | Series Companion DLLs (copy from your FOCAS2 CD) | How to Run |
|---|---|---|---|---|
| **64-bit (`x64`, default on 64-bit Windows)** | `FWLIB64.dll` | `fwlibe64.dll` | `fwlib30i64.dll`, `fwlib0iD64.dll`, `fwlibNCG64.dll`, etc. | `dotnet run -- 192.168.1.100 --dll-dir C:\focas\lib64` |
| **32-bit (`x86`)** | `FWLIB32.dll` | `fwlibe1.dll` | `fwlib30i.dll`, `fwlib0iD.dll`, `fwlib150i.dll`, etc. | `dotnet run -r win-x86 -- 192.168.1.100 --dll-dir C:\focas\lib32` |

> **Why Windows C `long` is `int` in C#**: On both 32-bit and 64-bit Windows (LLP64 ABI), C `long` in FOCAS structs (`ODBACT.data`, `ODBALMMSG2.alm_no`, and the `timeout` parameter of `cnc_allclibhndl3`) is a **32-bit signed integer (`int` / `Int32`)** — *not* a 64-bit C# `long` (`Int64`). Declaring C# `long` misaligns struct offsets by 4 bytes and corrupts spindle RPM and alarm text. `FocasNative.cs` uses exact 4-byte `int` fields with `Pack = 4`.

### 4. Poll Live Read-Only Telemetry (Console or JSON)

```bash
# Human-readable shop-floor diagnostic snapshot
dotnet run -- 192.168.1.100 --port 8193 --timeout 10 --dll-dir C:\focas\lib64

# Structured JSON output for Node-RED, Python, or MES ingestion tests
dotnet run -- 192.168.1.100 --dll-dir C:\focas\lib64 --json
```

---

## Common FOCAS Return Codes & Field Fixes

| Return Code | Constant | Root Cause & Field Fix |
|---:|---|---|
| **`0`** | `EW_OK` | Call succeeded. |
| **`-16`** | `EW_SOCKET` | **TCP socket error.** Check physical link, IP/subnet, TCP `8193` firewall rules, or leaked FOCAS handles from crashed clients that exhausted the CNC's socket pool. Tear down with `cnc_freelibhndl`, back off 2–5 s, then re-allocate via `cnc_allclibhndl3`. |
| **`-15`** | `EW_NODLL` | **Companion DLL missing.** `FWLIB64.dll` loaded, but `fwlibe64.dll` (or the controller-specific `fwlib30i64.dll` / `fwlib0iD64.dll`) is missing from the same folder. |
| **`-8`** | `EW_HANDLE` (`EW_HNDL`) | **Invalid library handle.** Handle was never allocated, already freed, invalidated after an `EW_SOCKET` drop, or shared across multiple threads without a mutex lock (`FlibHndl` is thread-sensitive!). |
| **`-1`** | `EW_BUSY` | CNC subsystem busy; retry after a 100–250 ms delay. |
| **`6`** | `EW_NOOPT` | **CNC option missing.** The FOCAS2 / Ethernet Data Window option is not activated on this controller. |

---

## Go Deeper: Wire-Level FANUC Guides & Multi-Brand CNC/PLC Code on aiot.do

Need to run FANUC collection on **Linux / Docker / ARM edge gateways without Windows DLLs**, or integrate **Haas, Okuma, Mazak, Siemens 840D, HEIDENHAIN, Mitsubishi, Syntec, Brother, and 26 PLC brands**?

- **[Complete FANUC Data Collection Overview (Free)](https://aiot.do/en/docs/fanuc-cnc-overview)** — Dual-path roadmap covering CNC Ethernet TCP `8193` and FANUC Robot PC Interface TCP `60008`, safety levels (L1–L3), and 12 free sub-guides (no sign-up required).
- **[FANUC FOCAS Field Notes: Official API Names to Wire Command Blocks (Free)](https://aiot.do/en/docs/fanuc-focas-field-notes)** — How `cnc_allclibhndl3`, `cnc_acts`, `cnc_rdpmcrng`, and `cnc_rdmacro` map to the underlying CR dual-channel TCP `8193` wire protocol (`00 01` / `00 02` handshake trailers, 10-byte headers, PMC region codes, and disconnect frame `A0A0A0A0 0100 02 01 0000`).
- **[FANUC Known Traps & Online Troubleshooting (Free)](https://aiot.do/en/docs/fanuc-cnc-troubleshooting)** — Fragmented 10-byte headers, shift vs. power-of-10 scaling, and variable-length alarm slicing.
- **[Free Multi-Form C# WinForms Demo](https://aiot.do/en/projects/fanuc-focas-api-demo-vs2015-c-winforms)** & **[Free FANUC Raw-Frame Node-RED Flows](https://aiot.do/en/projects/fanuc-node-red)** — Inspectable online in the `aiot.do` code browser.
- **[277 CNC & PLC Source Code Packages](https://aiot.do/en/projects)** & **[One-Time Multi-Brand Bundles](https://aiot.do/en/bundles)** — Runnable C#, C++, and Node-RED packages for Okuma OSP-API, Siemens 840D raw S7, Haas MDC/Q, Mazak Smooth, HEIDENHAIN DNC/LSV2, Brother TCP, Allen-Bradley CIP, Mitsubishi MELSEC, and Omron FINS. Every purchase is **one-time** (no subscription).
- **[AI Assistant & MCP Server (1,000 Free Calls/Month)](https://aiot.do/en/docs/mcp-guide)** — Connect Claude Desktop, Cursor, or VS Code directly to `https://aiot.do/mcp-search/` to query register tables and source code inside your IDE.
- **[Team & Commercial Licensing](https://aiot.do/en/team)** — Commercial client-project rights and custom controller protocol engineering for system integrators and MES teams (`support@aiot.do`).

---

## License

MIT License — see [LICENSE](LICENSE). FANUC and FOCAS are trademarks of FANUC CORPORATION; this project is an independent diagnostic utility and is not affiliated with or endorsed by FANUC.
