# LYBtRpaFix

[简体中文](README.zh-CN.md)

Renamed from `BtRpaFix-kext`; the kext is still `BtRpaFix.kext`.

Lilu kernel plugin (`0.3.2`) that fixes Apple Watch BLE Resolvable Private Address (RPA) Filter Accept List mismatches, Broadcom-specific `LE_READY_WAIT_FOR_PHY` stalls, and post-S3-wake USB fallback/crash races in `/usr/sbin/bluetoothd` on non-Apple Bluetooth controllers (such as MediaTek MT7925) on macOS.

Hooks `_cs_validate_page` via Lilu at page-validation time, scans `/usr/sbin/bluetoothd` with masked byte signatures, and patches mapped pages in memory without touching the sealed system volume (SIP stays enabled).

## How it works

Apple Watch rotates its BLE Resolvable Private Address (RPA) continuously. Because `bluetoothd` assumes Apple Broadcom firmware resolves RPAs inside the controller, non-Apple chips stall at two points:

| Patch | Target site in `bluetoothd` | Purpose |
| --- | --- | --- |
| `h1` (`hook1_save_rpa`) | Post-resolution RPA write-back site | Records peer identity address -> latest live RPA in a 16-slot ring table in `__DATA` |
| `h2` (`hook2_add_fal`) | `LE_Add_Device_To_Filter_Accept_List (0x2011)` | Substitutes the peer's latest live RPA (`active_rpa`) before writing to the Filter Accept List |
| `h3` (`hook3_rem_fal`) | `LE_Remove_Device_From_Filter_Accept_List (0x2012)` | Removes entries using the exact `active_rpa` written to the controller |
| `h4` (`hook4_clr_fal`) | `LE_Clear_Filter_Accept_List (0x2010)` | Clears active RPA flags across all 16 slots when the Filter Accept List is cleared |
| `cave` | `__TEXT` header zero gap (tail fallback) | Parses `bluetoothd` Mach-O `__TEXT` / `__DATA` gaps and relocates PIC x86_64 trampolines at runtime; uses a header zero gap only when strictly past `round_page(32 + sizeofcmds)`, otherwise falls back to the `__TEXT` tail (`0x100aa2eb0`, file `0xaa6eb0`, 336 B aligned on Tahoe `25G83`/`25G342`) protected by `PageGuard` so Mach-O load-command pages stay unmodified across `bluetoothd` respawns |
| `phy` (`phy_wait_bypass`) | `LE_READY_WAIT_FOR_PHY` branch | Bypasses the Broadcom-specific PHY wait (`0x74` -> `0xeb`) so `sharingd` receives BLE readiness immediately |
| `uext` (`usb_force_ext`) | `Found_USB_Dongle` epilogue (`0x1000e9e1a`) | Sets `gUseInternalController = FALSE` and returns `TRUE` so `bluetoothd` enters the `bm3_usb` 1 s polling loop (`IOThreadFunc`) instead of falling back to `BCM_4350C2` / `/dev/cu.BLTH` (15 s timeout + `ExcUserFault 1201`) |
| `uexte` (`usb_force_ext_early`) | `Found_USB_Dongle` `IOServiceGetMatchingServices` check (`0x1000e99b6`) | Zeros `iter` on error and falls through when `kr=0, iter=0`, preventing an early exit from skipping `uext` if `bluetoothd` starts before USB ports finish re-enumerating after S3 wake |
| `dchk` (`hook5_check_devif`) | `DeviceRequestAsync Error` path (`0x1000edecb`) | NULL-checks `[rbx+0x20]` (`btdev->deviceInterface`) before dereference |
| `ree` (`hook6_safe_reenum`) | `USBDeviceReEnumerate` call site (`0x1000edf55`) | NULL-checks `[rbx+0x20]` and vtable pointer before tail-call, returning `0xe00002c0` instead of `SIGSEGV` when `BTDeviceClose` concurrently clears `deviceInterface` |

Since **0.2.0**, patching uses dynamic Mach-O parsing, masked x86_64 signature scanning, and runtime RIP-relative relocation (verified on macOS Tahoe `26.6.2 (25G83)` and `26.7.3 (25G342)`). Unmatched sites are skipped without writing.

### APFS SSV PageGuard (0.3.0)

On sealed APFS system volumes (`UF_COMPRESSED`), `decmpfs_pagein_compressed` verifies 16 KB (4-page) clusters with SHA-256. When a Lilu plugin modifies a page inside `_cs_validate_page` and another page in that same 16 KB cluster is evicted and faulted back in, APFS raises `apfs_announce_hash_mismatch` / `error 94 (EBADMSG)` and kills `bluetoothd` with `SIGBUS`.

**0.3.0** addresses this in kernel space without disabling SSV or pinning memory from userspace:
- Hashes each `/usr/sbin/bluetoothd` 4 KB page with FNV-1a before and after `_cs_validate_page` so pages patched by `BtRpaFix` and earlier-loaded Bluetooth Lilu plugins (`BlueToolFixup`, `LegionBtFix`, `BtLeDlFix`) are tracked automatically.
- Hooks `_vnode_pagein` (`upl == NULL` path) and calls `ubc_msync(..., UBC_INVALIDATE)` on tracked neighbor pages in the same 16 KB block before APFS reads the cluster; APFS validates the clean block from disk and `_cs_validate_page` re-applies the patches.
- Includes a one-shot `EBADMSG (94)` cluster invalidate and retry fallback if a different load order lets a mismatch slip through.

Tested on macOS `26.7.3 (25G342)` with `BlueToolFixup` + `LegionBtFix` + `BtLeDlFix` + `BtRpaFix`: `trk=13`, 7 single-page `msync(MS_INVALIDATE)` + `mmap` fault tests across patched clusters (`cl 1`, `cl 137`, `cl 142`, `cl 59`, `cl 223`, plus `cl 127` slots 0 and 3) all exited `0` with `ev=7`, `rt94=0`, `err=0` (and clean unpatched `cl 681` exited `0` with `ev +0`), `bluetoothd` kept PID `167`, and `dmesg` logged zero `error 94` messages.

### S3 wake USB recovery and crash fix (0.3.2)

After S3 wake on MT7925 (`0489:E111`), `bluetoothd` respawns before USB re-enumeration finishes and `Found_USB_Dongle` runs once. Previously it missed the dongle, fell back to `BCM_4350C2` / `/dev/cu.BLTH` for 15 s (`ExcUserFault_bluetoothd`, `reason=1201`), and intermittently hit `SIGSEGV` at `+0xedf59` when `BTDeviceClose` cleared `[rbx+0x20]` concurrently with `DeviceRequestAsync Error`.

Tested on macOS Tahoe `26.7.3 (25G342)` / MT7925 (`0489:E111`), paired with `WTLWirelessBt` opening `BT_ACL_If@0` synchronously in `start()`:
- Before: ~16.5 s in `BlSt Unknown` (`open("/dev/cu.BLTH")` 15 s timeout), `ExcUserFault_bluetoothd` (`reason=1201`) on wake, and `SIGSEGV` at `+0xedf59` (`bluetoothd-2027-01-01-172715.ips`, `175152.ips`).
- After (79 s S3 sleep, `PWRB/Lid Open` wake): `PoweredOn` in 3.37 s (1.35 s USB re-enumeration + 1.77 s firmware upload + 0.20 s `bluetoothd` takeover), 0 `ExcUserFault`, 0 `SIGSEGV`, `err=0`.
- Limitation: `uext`/`uexte` forces the external USB dongle path; machines with a working internal UART Bluetooth controller should pass `-btrpafixnowakefix`.

Scope with Wi-Fi drivers:
- `BtRpaFix.kext` alone fixes BLE connection and key exchange for manual Apple Watch double-click approvals (Passwords, `sudo`, System Settings).
- Paired with an AWDL + Ranging Wi-Fi driver (for example `WTLWireless.kext`), it also supports lock-screen Auto Unlock.

## Security model and limitations

- End-to-end authentication stays intact: unlocking and approvals still require Apple's iCloud pairing keys, encrypted BLE channel, `AuthToken` exchange, and an unlocked Watch on your wrist. Sensitive prompts still require a physical side-button double-click.
- In-memory only: no Keychain access, no password logging, no disk persistence, and no network traffic.
- Lock-screen proximity check (RSSI vs hardware FTM): genuine Macs use 802.11mc FTM Time-of-Flight ranging to resist radio relay amplification. Non-Apple Wi-Fi drivers on macOS lack Apple's proprietary FTM channel and rely on recent AWDL air-frame freshness (for example within 5 s) plus hardware RSSI (for example `-60 dBm`). That filters distant devices in everyday environments, but RSSI-based checks cannot defend against a dedicated high-power RF relay attack.
- `PageGuard` only covers `/usr/sbin/bluetoothd` (not other `_cs_validate_page` targets such as `dyld_shared_cache`). If `_vnode_pagein`, `_ubc_msync`, or `_vnode_vid` cannot be resolved, it disables itself and leaves RPA/PHY patching active.
- Hardening options via `WTLWireless.kext` `boot-args`:
  - `mtkrangingrssi=-55` or `mtkrangingrssi=-50` tightens the proximity threshold.
  - `mtkranging=0` disables RSSI-based lock-screen Auto Unlock while keeping BLE double-click approvals working.

## Install, verify, and boot-args

1. Download `BtRpaFix.kext` from [Releases](https://github.com/KSLengYu/LYBtRpaFix/releases), copy it to `EFI/OC/Kexts/`, and enable it under OpenCore `config.plist -> Kernel -> Add`.
2. Load it after **Lilu.kext** (`>= 1.2.0`) and after other `bluetoothd` Lilu plugins (`BlueToolFixup`, `LegionBtFix`, `BtLeDlFix`) so proactive `PageGuard` hashing covers all of them.

After rebooting, run:

```bash
sysctl debug.btrpafix
```

**0.3.1** keeps header-gap placement strictly past `round_page(32 + sizeofcmds)`: in `0.3.0`, `slice 0x26d0` fell on `page# 2` (`0x2000..0x2fff`), which shares a 4 KB page with `LC_CODE_SIGNATURE` ending at `0x26c8`. After S3 wake caused `bluetoothd` to re-exec, `load_machfile()` rejected `page# 2` with `OS_REASON_EXEC (namespace: 9, code: 0x1)`. Falling back to `loc=tail` (`0x100aa2ee0`, `cl 681`) avoids load-command pages while `PageGuard` handles the `__TEXT`/`__DATA_CONST` 16 KB boundary.

Expected output (`rt=1 lay=1`, `>=1` for `h1`-`phy`, `pg=1`, and `err=0`; `phy` changes from `0` to `>=1` once the first Watch BLE session faults that code page in):

```text
debug.btrpafix: v=0.3.2 rt=1 lay=1 h1=1 h2=1 h3=1 h4=1 cave=1 phy=1 uext=1 uexte=1 dchk=1 ree=1 loc=tail pg=1 trk=14 ev=0 rt94=0 err=0
```

Extra `0.3.0`/`0.3.2` fields: `uext`, `uexte`, `dchk`, `ree` (post-S3 wake fix sites), `loc` (`hdr` / `tail` / `none` cave placement), `pg` (`PageGuard` active), `trk` (tracked modified `bluetoothd` pages), `ev` (proactive neighbor invalidations), `rt94` (fallback `EBADMSG` retries), `err` (`ubc_msync` errors).

Boot-args:
- `-btrpafixoff`: disable all runtime patches.
- `-btrpafixnoguard`: disable the `_vnode_pagein` APFS `PageGuard` while keeping RPA/PHY patches active.
- `-btrpafixnowakefix`: disable `uext`, `uexte`, `dchk`, and `ree` while keeping RPA/PHY and `PageGuard` active.
- `-btrpafixdbg`: enable verbose diagnostic kernel logs.
- `-btrpafixbeta`: standard Lilu flag to allow loading on unsupported/beta macOS builds.

## Build from source

Requires Xcode or Command Line Tools:

```bash
./build.sh
```

**build.sh** runs `gen_trampoline.py` to assemble `trampoline.S` into `trampoline_blob.h` and outputs `out/BtRpaFix.kext`.

## References

- [acidanthera/BrcmPatchRAM PR 44](https://github.com/acidanthera/BrcmPatchRAM/pull/44)
- [watchthelight-labs/WTLWireless issue 42](https://github.com/watchthelight-labs/WTLWireless/issues/42)

## License

Written from scratch with no GPL code or dependencies under the [Apache License 2.0](LICENSE). At runtime it links against Apple kernel KPIs and [Lilu](https://github.com/acidanthera/Lilu) (BSD-3-Clause).
