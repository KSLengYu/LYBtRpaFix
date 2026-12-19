# LYBtRpaFix

[简体中文](README.zh-CN.md)

Renamed from `BtRpaFix-kext`; the kext is still `BtRpaFix.kext`.

Lilu kernel plugin (`0.2.0`) that fixes Apple Watch BLE Resolvable Private Address (RPA) Filter Accept List mismatches and Broadcom-specific `LE_READY_WAIT_FOR_PHY` stalls in `/usr/sbin/bluetoothd` on non-Apple Bluetooth controllers (such as MediaTek MT7925) on macOS.

Hooks `_cs_validate_page` via Lilu at page-validation time, scans `/usr/sbin/bluetoothd` with masked byte signatures, and patches mapped pages in memory without touching the sealed system volume (SIP stays enabled).

## How it works

Apple Watch rotates its BLE Resolvable Private Address (RPA) continuously. Because `bluetoothd` assumes Apple Broadcom firmware resolves RPAs inside the controller, non-Apple chips stall at two points:

| Patch | Target site in `bluetoothd` | Purpose |
| --- | --- | --- |
| `h1` (`hook1_save_rpa`) | Post-resolution RPA write-back site | Records peer identity address -> latest live RPA in a 16-slot ring table in `__DATA` |
| `h2` (`hook2_add_fal`) | `LE_Add_Device_To_Filter_Accept_List (0x2011)` | Substitutes the peer's latest live RPA (`active_rpa`) before writing to the Filter Accept List |
| `h3` (`hook3_rem_fal`) | `LE_Remove_Device_From_Filter_Accept_List (0x2012)` | Removes entries using the exact `active_rpa` written to the controller |
| `h4` (`hook4_clr_fal`) | `LE_Clear_Filter_Accept_List (0x2010)` | Clears active RPA flags across all 16 slots when the Filter Accept List is cleared |
| `cave` | `__TEXT` tail zero cave | Parses `bluetoothd` Mach-O `__TEXT` / `__DATA` tail zero caves and relocates PIC x86_64 trampolines at runtime |
| `phy` (`phy_wait_bypass`) | `LE_READY_WAIT_FOR_PHY` branch | Bypasses the Broadcom-specific PHY wait (`0x74` -> `0xeb`) so `sharingd` receives BLE readiness immediately |

Since **0.2.0**, patching uses dynamic Mach-O parsing, masked x86_64 signature scanning, and runtime RIP-relative relocation (verified on macOS Tahoe `26.6.2 (25G83)` and `26.7.3 (25G342)`). Unmatched sites are skipped without writing.

Scope with Wi-Fi drivers:
- `BtRpaFix.kext` alone fixes BLE connection and key exchange for manual Apple Watch double-click approvals (Passwords, `sudo`, System Settings).
- Paired with an AWDL + Ranging Wi-Fi driver (for example `WTLWireless.kext`), it also supports lock-screen Auto Unlock.

## Security model and limitations

- End-to-end authentication stays intact: unlocking and approvals still require Apple's iCloud pairing keys, encrypted BLE channel, `AuthToken` exchange, and an unlocked Watch on your wrist. Sensitive prompts still require a physical side-button double-click.
- In-memory only: no Keychain access, no password logging, no disk persistence, and no network traffic.
- Lock-screen proximity check (RSSI vs hardware FTM): genuine Macs use 802.11mc FTM Time-of-Flight ranging to resist radio relay amplification. Non-Apple Wi-Fi drivers on macOS lack Apple's proprietary FTM channel and rely on recent AWDL air-frame freshness (for example within 5 s) plus hardware RSSI (for example `-60 dBm`). That filters distant devices in everyday environments, but RSSI-based checks cannot defend against a dedicated high-power RF relay attack.
- Hardening options via `WTLWireless.kext` `boot-args`:
  - `mtkrangingrssi=-55` or `mtkrangingrssi=-50` tightens the proximity threshold.
  - `mtkranging=0` disables RSSI-based lock-screen Auto Unlock while keeping BLE double-click approvals working.

## Install, verify, and boot-args

1. Download `BtRpaFix.kext` from [Releases](https://github.com/KSLengYu/LYBtRpaFix/releases), copy it to `EFI/OC/Kexts/`, and enable it under OpenCore `config.plist -> Kernel -> Add`.
2. Load it after **Lilu.kext** (`>= 1.2.0`).

After rebooting, run:

```bash
sysctl debug.btrpafix
```

Expected output (`rt=1 lay=1` and `>=1` for `h1`-`phy`; `phy` changes from `0` to `>=1` once the first Watch BLE session faults that code page in):

```text
debug.btrpafix: v=0.2.0 rt=1 lay=1 h1=1 h2=1 h3=1 h4=1 cave=1 phy=1
```

Boot-args:
- `-btrpafixoff`: disable all runtime patches.
- `-btrpafixdbg`: enable verbose diagnostic kernel logs.
- `-btrpafixbeta`: standard Lilu flag to allow loading on unsupported/beta macOS builds.

## Build from source

Requires Xcode or Command Line Tools:

```bash
./build.sh
```

**build.sh** runs `gen_trampoline.py` to assemble `trampoline.S` into `trampoline_blob.h` and outputs `out/BtRpaFix.kext`.

## License

Written from scratch with no GPL code or dependencies under the [Apache License 2.0](LICENSE). At runtime it links against Apple kernel KPIs and [Lilu](https://github.com/acidanthera/Lilu) (BSD-3-Clause).
