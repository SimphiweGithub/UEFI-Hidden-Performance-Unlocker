# Pre-Boot UEFI Hidden Performance Auditor & Unlocker (`v1.0.1`)

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL%20v3-blue.svg)](LICENSE)
[![Target: x86_64 UEFI](https://img.shields.io/badge/Target-x86__64%20UEFI%20%2B%20Win64-0078D6.svg)](#quick-start)
[![Compiler: Zig 0.16+](https://img.shields.io/badge/Build-Zig%200.16%2B-F7A41D.svg)](#building-from-source)

Bare-metal `x86_64` UEFI application (`uefi-perf-audit.efi`), native Windows GUI (`uefi-perf-gui.exe`), and companion CLI (`uefi-perf-tool.exe`) with a **One-Shot Windows ↔ Pre-Boot `BootNext` Bridge**.

Dynamically discovers **29 hidden `Setup` / `SaSetup` / `CpuSetup` / `PchSetup` NVRAM knobs** directly from UEFI HII/IFR firmware forms (zero hardcoded BIOS-version offsets), applies **11 zero-brick-risk Tier 1 Desktop Low-Latency** settings in a ~2-second pre-boot pass (even when the BIOS runtime-locks `EndOfDxe` NVRAM variables against Windows writes), audits PCIe ReBAR / ASPM / Intel IMC `MCHBAR` (`MC_LOCK`) hardware state, saves immutable stock snapshots, verifies every byte with readback, and restores stock in one click.

> **Related Dell G15 5510 toolkits:**
> - **GPU `210 MHz` / `752 W` SW Power Cap Fix:** [Nvidia-RTX-Mobile-210MHz-Fix](https://github.com/SimphiweGithub/Nvidia-RTX-Mobile-210MHz-Fix)
> - **Sticky `EC 0x0E9A` + `CpuSetup` Undervolt Unlock:** [Dell-G15-5510-CPU-Undervolt-Unlock](https://github.com/SimphiweGithub/Dell-G15-5510-CPU-Undervolt-Unlock)

---

## Live Bare-Metal Proof (`Dell G15 5510`, BIOS `1.38.0`)

Booted on bare metal via both `F12` and the automated one-shot **`BootNext`** bridge — exporting **`5,664,680 B`** (`9` VarStores, **`3,286` IFR questions**) from live `EFI_HII_DATABASE_PROTOCOL`, inspecting both GPUs (`10DE:2520` RTX 3060 with `8192 MiB` ReBAR active + `8086:9BC4` Intel UHD), and resolving all **29/29 hidden performance & audit knobs** dynamically with zero hardcoded offsets:

![Bare-metal UEFI audit output on Dell G15 5510 BIOS 1.38.0](docs/baremetal-dell-g15-5510-audit.jpg)

### Bare-Metal Hardware & IMC Audit Findings (`BIOS 1.38.0`)
- **Why One-Shot Pre-Boot `BootNext` Matters:** On Dell BIOS `1.38.0`, all 4 Setup VarStores (`Setup`, `SaSetup`, `CpuSetup`, `PchSetup`, attributes `0x7`) **read cleanly in Windows** via `GetFirmwareEnvironmentVariableExW`, but runtime Windows writes are blocked (`Win32 error 19: The media is write protected` via `EndOfDxe` `VariableLock`). However, standard UEFI `BootNext` (`Boot0050..005F`) IS writable from Windows and honored cleanly on reboot.
- **Intel Comet Lake-H IMC / `MCHBAR` Audit (`0:0.0 DID 0x9B44`, `MCHBAR 0xFED10000`):**
  - `MC_LOCK (0x50FC) = 0x0000008F [LOCKED]` — volatile post-MRC MMIO writes are hardware-locked even with `Realtime Memory Timing (SaSetup[0x206]) = 1`.
  - Channel registers `0x4000=0x300C2F15` (`tRP=21`, `tRAS=47`, `tRTP=12`) and `0x4004=0x0002481F` (`tFAW=31`, `tRRD_L=8`, `tRRD_S=4`) verify true silicon timings directly from hardware.
  - Because `MC_LOCK` is set and Dell's BIOS `1.38.0` MRC rejects `Custom` DRAM profile subtiming overrides at fixed `1.20 V` SO-DIMM voltage, all **11 DDR4 timing/profile knobs are intentionally locked `READ-ONLY` for audit** so the GUI/CLI stay 100% zero-brick-risk.

---

## Architecture: One-Shot Windows ↔ Pre-Boot `BootNext` Bridge

```
Windows GUI / CLI (Admin)
  1. Saves immutable SHA-256 stock dumps (bin\backups\stock\*.bin)
  2. Stages bin\uefi-perf-audit.efi to GPT ESP (\EFI\UEFI-PERF-UNLOCK\)
  3. Writes FNV-1a checksummed pending.bin + arms one-shot UEFI BootNext (BootOrder untouched)
       │
       ▼  (Clean Windows Restart - no F12 key mashing)
Pre-Boot UEFI App (uefi-perf-audit.efi, pre-EndOfDxe)
  4. Immediately deletes pending.bin FIRST (anti-boot-loop guarantee)
  5. Checks Dell `EC 0x0E9A` (`EcStorageAgentDxe` + `DellVariable2Dxe` fallback; auto-clears `0x0E9A -> 0x00` with readback verify if latched) & exports live HII/IFR offsets
  6. Cross-checks HII offsets/widths, saves `PerfBak_*` NVRAM backups, applies & readback-verifies
  7. Logs `PEI BootMode`, `MSR 0x194`/`0xE2`, `EC 0x0E9A` & op results to `\EFI\UEFI-PERF-UNLOCK\last-result.txt`, then cold-reboots straight back to Windows (~2s)
```

### Files

| Component | Purpose |
| :--- | :--- |
| [`src/common/hii_ifr_parser.h`](src/common/hii_ifr_parser.h) | Freestanding C11 UEFI 2.x HII String (`0x04`) + IFR Forms (`0x02`) parser + `hii-map.bin` cache (`v5`), shared across all 3 binaries. |
| [`src/common/perf_job.h`](src/common/perf_job.h) | Shared FNV-1a checksummed one-shot job protocol (`APPLY`, `RESTORE`, `AUDIT_IMC`). |
| [`src/uefi/uefi_perf_audit.c`](src/uefi/uefi_perf_audit.c) | Bare-metal `x86_64-uefi` app ([`bin/uefi-perf-audit.efi`](bin/uefi-perf-audit.efi)): PCIe/ReBAR & `MCHBAR` IMC auditor, one-shot job runner, interactive `[D]`/`[R]`/`[C]` menu. |
| [`src/win/uefi_nvram_win32.h`](src/win/uefi_nvram_win32.h) | Windows NVRAM runtime reader/backup helper (`GetFirmwareEnvironmentVariableExW`, SHA-256 disk stock snapshots). |
| [`src/win/uefi_boot_bridge.h`](src/win/uefi_boot_bridge.h) | GPT ESP volume locator, EFI auto-stager, `Boot0050..005F` + `BootNext` manager, `last-result.txt` reader, clean Windows reboot. |
| [`src/win/uefi_perf_gui.c`](src/win/uefi_perf_gui.c) | Light tabbed native Win32 GUI ([`bin/uefi-perf-gui.exe`](bin/uefi-perf-gui.exe) + [`manifest`](bin/uefi-perf-gui.exe.manifest)): `PCIe & GPU`, `CPU & C-States`, `RAM & System`, `Pre-Boot & Log`. |
| [`src/win/uefi_perf_tool.c`](src/win/uefi_perf_tool.c) | Windows CLI ([`bin/uefi-perf-tool.exe`](bin/uefi-perf-tool.exe)): `status`, `parse-hii`, `nvram ...`, `stage` / `unstage`. |
| [`llms.txt`](llms.txt) | Machine-readable project summary and supported commands/knobs. |

---

## Dynamically Discovered Knobs (`BIOS 1.38.0` Verified `29/29`)

### Tier 1: Zero-Brick-Risk Desktop Low-Latency Pack (`11` knobs)

Applied together via **Tier 1 Desktop** in GUI (`Apply & Reboot Now`) or `uefi-perf-tool.exe nvram queue-desktop --reboot`:

| Category | Knob | Resolved VarStore & Offset | Desktop Target | Effect |
| :--- | :--- | :--- | :--- | :--- |
| **PCIe & GPU** | **PEG0 ASPM** | `SaSetup[0x055]` | `0 (Disabled)` | Eliminates RTX 3060 PCIe L0s+L1 mid-frame wake stalls |
| **PCIe & GPU** | **Native ASPM** | `Setup[0x012]` | `0 (Disabled)` | Prevents Windows from overriding BIOS ASPM policy |
| **PCIe & GPU** | **DMI Link ASPM (SA)** | `SaSetup[0x123]` | `0 (Disabled)` | Cuts CPU ↔ PCH DMI link sleep wake latency |
| **PCIe & GPU** | **DMI Link ASPM (PCH)** | `PchSetup[0x4F6]` | `0 (Disabled)` | Cuts PCH-side DMI/NVMe/USB sleep jitter |
| **PCIe & GPU** | **PCIe Clock Gating** | `PchSetup[0x0D0]` | `1 (Disabled)` | Keeps PCIe root clocks continuously running (`1=Disabled`) |
| **CPU & C-States** | **Package C-State Limit** | `CpuSetup[0x046]` | `0 (C0/C1)` | Caps package sleep at C0/C1 without disabling core turbo |
| **CPU & C-States** | **Enhanced C-states (C1E)** | `CpuSetup[0x010]` | `0 (Disabled)` | Prevents brief idle clock/voltage drops on frame micro-pauses |
| **CPU & C-States** | **C6DRAM** | `CpuSetup[0x0DF]` | `0 (Disabled)` | Eliminates C6 DRAM context flush/restore stalls |
| **CPU & C-States** | **Energy Efficient Turbo** | `CpuSetup[0x1AF]` | `0 (Disabled)` | Disables efficiency-based opportunistic turbo down-binning |
| **CPU & C-States** | **Race To Halt (RTH)** | `CpuSetup[0x00A]` | `0 (Disabled)` | Removes clock spikes meant solely to enter deep sleep faster |
| **CPU & C-States** | **Ring Down Bin** | `CpuSetup[0x1C5]` | `0 (Disabled)` | Keeps L3/Ring cache clock steadier under mixed GPU+CPU load |

### System Firmware Unlocks & Read-Only Audit (`18` knobs)

- **System & Firmware (`8`):** `Above 4GB MMIO` (`SaSetup[0x0FA]`, SAFE-EDIT), `CFG Lock` (`CpuSetup[0x03E]`, SAFE-EDIT), `Overclocking Lock` (`CpuSetup[0x0DA]`, SAFE-EDIT), `SA GV` (`SaSetup[0x14B]`, SAFE-EDIT), `Realtime Memory Timing` (`SaSetup[0x206]`, SAFE-EDIT), `Resizable BAR` (if exposed by OEM HII), `PEG0 Max Payload size` (`SaSetup[0x07D]`, READ-ONLY), `Tcc Activation Offset` (`CpuSetup[0x07A]`, READ-ONLY).
- **DDR4 Memory Profile & Timings (`11`, READ-ONLY Audit):** `Memory profile` (`SaSetup[0x134]`), `tCL` (`0x010`), `tRAS` (`0x014`), `tRCD/tRP` (`0x016`), `tREFI` (`0x017`), `tRFC` (`0x019`), `tFAW` (`0x012`), `tRRD_L` (`0x01C`), `tRRD_S` (`0x01D`), `tWR` (`0x01F`), `NMode` (`0x023`).

> **Dell G15 5510 Note (`v1.0.1` Auto-Heal):** Entering `Ctrl+Esc` BIOS Recovery or performing a 30-second Power-Button RTC/CMOS reset latches Dell EC property **`0x0E9A = 1`**, which makes PEI `Mode 4` reset custom `Setup`/`CpuSetup`/`PchSetup`/`SaSetup` edits back to stock on every boot. Since **`v1.0.1`**, `uefi-perf-audit.efi` checks both `EcStorageAgentDxe` and `DellVariable2Dxe`, automatically clears `EC 0x0E9A -> 0x00` with readback verification before applying NVRAM edits during both one-shot `BootNext` and interactive `[D]` runs (zero `F12` needed), and records `PEI BootMode`, `MSR 0x194`, `MSR 0xE2`, and `EC 0x0E9A` diagnostics in `last-result.txt`. See also [Dell-G15-5510-CPU-Undervolt-Unlock](https://github.com/SimphiweGithub/Dell-G15-5510-CPU-Undervolt-Unlock).

---

## Quick Start

### Option A: GUI (Recommended)
1. Back up your BitLocker recovery key (`https://aka.ms/myrecoverykey`), then set **Secure Boot = Disabled** in BIOS (`F2`).
2. Keep **AC power plugged in** (`battery >= 15%`).
3. Run [`bin/uefi-perf-gui.exe`](bin/uefi-perf-gui.exe) (click **Relaunch as Admin** if launched unelevated).
4. On **Pre-Boot & Log**, load your extracted `Setup_body.efi` once (caches `bin\hii-map.bin` automatically for future launches).
5. Click **Tier 1 Desktop** → **Apply & Reboot Now** (or **Queue for Next Reboot**). Your PC reboots, applies and readback-verifies all 11 knobs in ~2 seconds pre-boot, and boots straight back to Windows.
6. Verify **`Desktop`** status across Tabs 0–1 and read the full pre-boot report on **Pre-Boot & Log** (`last-result.txt`).

### Option B: CLI (`Administrator PowerShell`)
```powershell
# 1. Read-only system, Secure Boot & GPU BAR1 (ReBAR) audit
.\bin\uefi-perf-tool.exe status

# 2. Parse & cache HII/IFR offsets from Setup_body.efi (once per BIOS update)
.\bin\uefi-perf-tool.exe nvram cache-hii <path\to\Setup_body.efi>

# 3. Inspect live NVRAM values & save immutable stock backups
.\bin\uefi-perf-tool.exe nvram read
.\bin\uefi-perf-tool.exe nvram backup

# 4. Apply all 11 Tier 1 Desktop Low-Latency knobs via one-shot BootNext
.\bin\uefi-perf-tool.exe nvram queue-desktop --reboot

# 5. Inspect last pre-boot report or restore stock NVRAM defaults anytime
.\bin\uefi-perf-tool.exe nvram last-result
.\bin\uefi-perf-tool.exe nvram queue-restore --reboot
```

### Option C: Manual `F12` Pre-Boot Menu
```powershell
.\bin\uefi-perf-tool.exe stage
```
Reboot → tap **`F12`** → **Boot From File** → select `\EFI\UEFI-PERF-UNLOCK\uefi-perf-audit.efi`. Press **`[D]`** to apply Tier 1 Desktop, **`[R]`** to restore stock `PerfBak_*`, **`[C]`** for Cold Reset, or **`[Q]`** to exit read-only. Clean up anytime with `.\bin\uefi-perf-tool.exe unstage`.

---

## Building from Source

Zero external dependencies — builds `uefi-perf-audit.efi`, `uefi-perf-tool.exe`, `uefi-perf-gui.exe`, and `uefi-perf-gui.exe.manifest` cleanly with [Zig](https://ziglang.org/) (`0.16+`):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

## License & Support

- **License:** [GNU General Public License v3.0 (GPL-3.0)](LICENSE) — 100% free and open source; modified or redistributed versions must remain open source under GPLv3.
- **Safety Disclaimer:** Modifying UEFI NVRAM variables carries inherent risk; keep AC power and battery connected, retain `bin\backups\stock\` + `PerfBak_*` snapshots, and never force unsupported DRAM timing overrides.
- **Support:** Optional support is welcome via **[GitHub Sponsors](https://github.com/sponsors/SimphiweGithub)**.
