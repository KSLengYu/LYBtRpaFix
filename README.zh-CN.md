# LYBtRpaFix

[English](README.md)

原仓库名 `BtRpaFix-kext`；内核扩展文件名仍为 `BtRpaFix.kext`。

Lilu 内核插件（`0.3.2`），修复非 Apple 原生蓝牙控制器（如 MediaTek MT7925）在 macOS `/usr/sbin/bluetoothd` 上因 BLE 随机隐私地址（RPA）过滤接收表不匹配、`LE_READY_WAIT_FOR_PHY` 超时以及 S3 唤醒后 USB 回退 UART 与空指针崩溃导致的问题。

通过 Lilu hook `_cs_validate_page` 在页校验阶段对 `/usr/sbin/bluetoothd` 做掩码特征扫描与内存补丁，不改系统卷，无需关闭 SIP。

## 工作原理

Apple Watch 会持续轮换 BLE 随机隐私地址（RPA）。`bluetoothd` 默认假设 Broadcom 芯片在硬件层解析 RPA，非原生芯片会卡在以下位置：

| 补丁项 | `bluetoothd` 对应位置 | 作用 |
| --- | --- | --- |
| `h1`（`hook1_save_rpa`） | RPA 解析后写回点 | 将对端身份地址与最新实时 RPA 记入 `__DATA` 的 16 槽环表 |
| `h2`（`hook2_add_fal`） | `LE_Add_Device_To_Filter_Accept_List (0x2011)` | 写过滤接收表前替换为对端最新 `active_rpa` |
| `h3`（`hook3_rem_fal`） | `LE_Remove_Device_From_Filter_Accept_List (0x2012)` | 删除表项时使用此前实际写入的 `active_rpa` |
| `h4`（`hook4_clr_fal`） | `LE_Clear_Filter_Accept_List (0x2010)` | 清空过滤表时清除 16 槽活跃标记 |
| `cave` | `__TEXT` 头部零洞（回退尾洞） | 动态解析 Mach-O `__TEXT` / `__DATA` 空洞并在运行时重定位 PIC x86_64 跳板；仅在严格越过 `round_page(32 + sizeofcmds)` 后才使用头部零洞，否则回退 `__TEXT` 尾部（Tahoe `25G83`/`25G342` 为 `0x100aa2eb0` / 文件偏移 `0xaa6eb0` / 336 B 对齐）并由 `PageGuard` 保护，避免改动加载命令页导致 `bluetoothd` 重启失败 |
| `phy`（`phy_wait_bypass`） | `LE_READY_WAIT_FOR_PHY` 分支 | 绕过等待 Broadcom 私有 PHY 状态（`0x74` -> `0xeb`），让 `sharingd` 立即收到 BLE 就绪 |
| `uext`（`usb_force_ext`） | `Found_USB_Dongle` 尾声（`0x1000e9e1a`） | 将 `gUseInternalController` 置为 `FALSE` 并返回 `TRUE`，让 `bluetoothd` 进入 `bm3_usb` 每秒轮询（`IOThreadFunc`），避免回退到 `BCM_4350C2` / `/dev/cu.BLTH`（15 s 超时并触发 `ExcUserFault 1201`） |
| `uexte`（`usb_force_ext_early`） | `Found_USB_Dongle` `IOServiceGetMatchingServices` 检查（`0x1000e99b6`） | 出错时将 `iter` 清零，且在 `kr=0, iter=0` 时继续向下落入 `uext`，避免 S3 唤醒早期 USB 尚未重枚举完成时提前退出绕过补丁 |
| `dchk`（`hook5_check_devif`） | `DeviceRequestAsync Error` 路径（`0x1000edecb`） | 解引用前检查 `[rbx+0x20]`（`btdev->deviceInterface`）是否为空 |
| `ree`（`hook6_safe_reenum`） | `USBDeviceReEnumerate` 调用点（`0x1000edf55`） | 尾调用前检查 `[rbx+0x20]` 与虚表指针；并发 `BTDeviceClose` 清空指针时返回 `0xe00002c0` 而不触发 `SIGSEGV` |

自 **0.2.0** 起采用动态 Mach-O 解析、掩码字节扫描与运行时 RIP 重定位（已在 macOS Tahoe `26.6.2 (25G83)` 和 `26.7.3 (25G342)` 交叉验证）；未命中特征码时跳过，不盲写。

### APFS SSV PageGuard（0.3.0）

在已封印的 APFS 系统卷（`UF_COMPRESSED`）上，`decmpfs_pagein_compressed` 按 16 KB（4 页）cluster 校验 SHA-256。Lilu 插件在 `_cs_validate_page` 原地改写页面后，同一 16 KB cluster 里若有另一页被回收或冷缺页再读入，APFS 会报 `apfs_announce_hash_mismatch` / `error 94 (EBADMSG)`，以 `SIGBUS` 杀掉 `bluetoothd`。

**0.3.0** 在内核侧处理这一冲突，无需关闭 SSV，也不在用户态 `mlock` 驻留内存：
- 在 `_cs_validate_page` 调用前后分别对 `/usr/sbin/bluetoothd` 当前 4 KB 页计算 FNV-1a 哈希，自动追踪 `BtRpaFix` 及更早加载的蓝牙 Lilu 插件（`BlueToolFixup`、`LegionBtFix`、`BtLeDlFix`）修改过的页面。
- hook `_vnode_pagein`（`upl == NULL` 路径），在 APFS 读取前用 `ubc_msync(..., UBC_INVALIDATE)` 驱逐同 16 KB cluster 内被追踪的邻居页，让 APFS 从磁盘读入干净整块并通过校验，随后由 `_cs_validate_page` 自动重打补丁。
- 若加载顺序不同仍偶发 `EBADMSG (94)`，兜底驱逐对应 16 KB cluster 并重试一次。

已在 macOS `26.7.3 (25G342)`（`BlueToolFixup` + `LegionBtFix` + `BtLeDlFix` + `BtRpaFix`）测试：`trk=13`，针对补丁块的 7 次单页 `msync(MS_INVALIDATE)` + `mmap` 缺页（`cl 1`、`cl 137`、`cl 142`、`cl 59`、`cl 223` 各 1 次，加上 `cl 127` 槽位 0 与槽位 3 共 2 次）全部返回 `0`，`ev=7`、`rt94=0`、`err=0`（已无补丁的 `cl 681` 亦返回 `0`、`ev +0`），`bluetoothd` 保持 PID `167`，`dmesg` 无 `error 94`。

### S3 唤醒 USB 恢复与崩溃修复（0.3.2）

MT7925（`0489:E111`）在 S3 唤醒后，`bluetoothd` 会在 USB 完成重枚举之前重启并只调用一次 `Found_USB_Dongle`。此前会漏检设备并回退 `BCM_4350C2` / `/dev/cu.BLTH` 阻塞 15 s（`ExcUserFault_bluetoothd`，`reason=1201`），且在 `BTDeviceClose` 与 `DeviceRequestAsync Error` 并发清空 `[rbx+0x20]` 时偶发 `+0xedf59` `SIGSEGV`。

在 macOS Tahoe `26.7.3 (25G342)` / MT7925（`0489:E111`）搭配 `WTLWirelessBt`（`start()` 同步打开 `BT_ACL_If@0`）实测：
- 修复前：唤醒后 `BlSt Unknown` 持续约 16.5 s（`open("/dev/cu.BLTH")` 15 s 超时），每次触发 `ExcUserFault_bluetoothd`（`reason=1201`），并出现 `+0xedf59` `SIGSEGV`（`bluetoothd-2027-01-01-172715.ips`、`175152.ips`）。
- 修复后（S3 睡眠 79 s，`PWRB/Lid Open` 唤醒）：3.37 s 进入 `PoweredOn`（USB 重枚举 1.35 s + 固件下载 1.77 s + `bluetoothd` 接管 0.20 s），0 次 `ExcUserFault`，0 次 `SIGSEGV`，`err=0`。
- 局限：`uext`/`uexte` 强制走外置 USB 控制器路径；自带可用内置 UART 蓝牙的机器需加 `-btrpafixnowakefix`。

与 Wi-Fi 驱动的分工：
- 单独安装 `BtRpaFix.kext`：修复 BLE 建连与密钥交换，支持密码应用、`sudo`、系统设置等 Apple Watch 手动双击确认。
- 搭配支持 AWDL + Ranging 的 Wi-Fi 驱动（如 `WTLWireless.kext`）：同时支持锁屏自动解锁。

## 安全边界与局限

- 鉴权链路不变：仍走苹果 iCloud 配对密钥、加密 BLE 信道与 `AuthToken` 握手；必须本人佩戴并已解锁的 Apple Watch 才能解锁或授权，敏感操作仍需手动双击侧边按钮。
- 仅驻留内存：不读钥匙串、不记录密码、不落盘、不联网。
- 锁屏距离判定差异（RSSI 对比硬件 FTM）：真 Mac（Broadcom）使用硬件 802.11mc FTM 飞行时间测距防射频中继；非原生网卡缺少苹果私有 FTM 通道，只能依赖近期 AWDL 空口帧时效（如 5 s 内）加硬件 RSSI 门限（如 `-60 dBm`）。日常场景可过滤远距离设备，但原理上无法防御专业级高功率 RF 中继放大攻击。
- `PageGuard` 仅覆盖 `/usr/sbin/bluetoothd`，不处理 `dyld_shared_cache` 等其他 `_cs_validate_page` 目标；若找不到 `_vnode_pagein`、`_ubc_msync` 或 `_vnode_vid`，会自动停用保护并保留 RPA/PHY 补丁。
- 在 `WTLWireless.kext` 的 `boot-args` 中可收紧策略：
  - `mtkrangingrssi=-55` 或 `mtkrangingrssi=-50`：缩小自动解锁距离半径。
  - `mtkranging=0`：关闭基于 RSSI 的锁屏自动解锁，仅保留手表手动双击确认。

## 安装、验证与启动参数

1. 从 [Releases](https://github.com/KSLengYu/LYBtRpaFix/releases) 下载 `BtRpaFix.kext`，放入 `EFI/OC/Kexts/` 并在 OpenCore `config.plist -> Kernel -> Add` 启用。
2. 确保排在 **Lilu.kext**（`>= 1.2.0`）以及 `BlueToolFixup`、`LegionBtFix`、`BtLeDlFix` 之后加载，以便 `PageGuard` 前置哈希覆盖全部蓝牙插件。

重启后检查：

```bash
sysctl debug.btrpafix
```

**0.3.1** 修正了头部零洞边界：`0.3.0` 选用的 `0x26d0` 落在 `page# 2`（`0x2000..0x2fff`），与结尾在 `0x26c8` 的 Mach-O 加载命令共用同一 4 KB 页；S3 唤醒后 `bluetoothd` 重新 `execve` 时，`load_machfile()` 校验该页哈希不匹配直接报 `OS_REASON_EXEC (namespace: 9, code: 0x1)`。改为越过 `round_page(32 + sizeofcmds)` 并在 Tahoe `25G83`/`25G342` 上回退 `loc=tail`（`0x100aa2ee0`、`cl 681`），由 `PageGuard` 处理 `__TEXT`/`__DATA_CONST` 16 KB 边界。

正常输出（`rt=1 lay=1`，`h1`-`phy` 为 `>=1`，`pg=1`，`err=0`；`phy` 在首次手表 BLE 建连缺页加载对应代码页后由 `0` 变为 `>=1`）：

```text
debug.btrpafix: v=0.3.2 rt=1 lay=1 h1=1 h2=1 h3=1 h4=1 cave=1 phy=1 uext=1 uexte=1 dchk=1 ree=1 loc=tail pg=1 trk=14 ev=0 rt94=0 err=0
```

`0.3.0`/`0.3.2` 新增字段：`uext`、`uexte`、`dchk`、`ree`（S3 唤醒修复位点）、`loc`（cave 位置：`hdr` / `tail` / `none`）、`pg`（`PageGuard` 是否启用）、`trk`（已追踪的被改页数）、`ev`（前置驱逐次数）、`rt94`（兜底 `EBADMSG` 重试次数）、`err`（`ubc_msync` 错误数）。

启动参数：
- `-btrpafixoff`：禁用全部运行时补丁。
- `-btrpafixnoguard`：关闭 `_vnode_pagein` APFS `PageGuard`，保留 RPA/PHY 补丁。
- `-btrpafixnowakefix`：关闭 `uext`、`uexte`、`dchk`、`ree`，保留 RPA/PHY 与 `PageGuard`。
- `-btrpafixdbg`：开启详细调试日志。
- `-btrpafixbeta`：标准 Lilu 参数，允许在未列出或 beta macOS 版本上加载。

## 编译

依赖 Xcode 或 Command Line Tools：

```bash
./build.sh
```

**build.sh** 先运行 `gen_trampoline.py` 汇编 `trampoline.S` 生成 `trampoline_blob.h`，输出 `out/BtRpaFix.kext`。

## 参考

- [acidanthera/BrcmPatchRAM PR 44](https://github.com/acidanthera/BrcmPatchRAM/pull/44)
- [watchthelight-labs/WTLWireless issue 42](https://github.com/watchthelight-labs/WTLWireless/issues/42)

## 许可证

全部源码独立编写，不含 GPL 代码，按 [Apache License 2.0](LICENSE) 发布；运行时对接 Apple 内核 KPI 与 [Lilu](https://github.com/acidanthera/Lilu)（BSD-3-Clause）。
