# Moaan SR9 (墨案电纸书) Root & Recovery

墨案 **Moaan SR9**（型号 EPD101）的 Magisk root 与原厂恢复完整资料包。
包含原厂 boot、Magisk 修补 boot、可直接 sideload 的刷机/恢复包、内核符号表与工具，便于复用与救砖。

> ⚠️ **风险提示**：刷机有风险，仅在你本人拥有的设备上操作。本仓库提供了原厂恢复包，正常情况下可随时刷回。操作前请确保电量充足、数据线可靠。

## 📌 卡开机/变砖救机 → 先读成功经验指南

**[RECOVERY_GUIDE.md](RECOVERY_GUIDE.md)** — 实测验证的救机成功路径 + 踩坑清单（避免走弯路）：
- 拆机断电池 + UBOOT/GND 短接进 FEL → **写 RTC GP6=0x5C 进本机原厂 Recovery**（不用外机 u-boot）→ 刷原厂 boot → 删坏模块 → 恢复 Magisk root，**数据无损**。
- 含 10 条踩坑清单（外机 u-boot 不匹配、Recovery 无法访问 /data、SRAM 地址覆盖、bulk 分块等）。

详细原始复盘见 [SR9_RECOVERY_HANDOFF.md](SR9_RECOVERY_HANDOFF.md)。

## 设备信息

| 项目 | 值 |
|---|---|
| 型号 | Moaan SR9 / EPD101（`virgo-perf1`） |
| SoC | 全志 Allwinner B300（sun8iw15），**单核** Cortex-A7，arm32 |
| 系统 | Android 8.1.0（SDK 27） |
| 内核 | 4.9.56 |
| 安全补丁 | 2018-07-05 |
| Build | `MAS_EPD101_L61M101_V35_220624`，test-keys，user |
| Bootloader | 已解锁（test-key），recovery 接受 **AOSP testkey** 签名 ZIP |
| 分区 | boot=`mmcblk0p4`，system=`mmcblk0p5`，recovery=`mmcblk0p8` |
| SELinux | Enforcing（Magisk root 上下文 `u:r:magisk:s0`） |

## 快速开始

设备只有电源键、无音量键：**进 recovery 用 `adb reboot recovery`，菜单用触摸操作。**

### 获取 Root（刷 Magisk）
```bash
adb reboot recovery
# 设备进入 recovery 菜单后，触摸选择 "Apply update from ADB"
adb sideload flash/magisk-root.zip
# 完成后触摸 "Reboot system now"
# 回到桌面后安装 Magisk 管理器：
adb install tools/Magisk-v26.4.apk
# 打开 Magisk App，若提示"修复运行环境"点继续（会自动重启，正常）
# 验证：
adb shell su -c id        # 应输出 uid=0(root) ... context=u:r:magisk:s0
```

### 恢复原厂（去 Root / 救砖）
```bash
adb reboot recovery
# 触摸 "Apply update from ADB"
adb sideload flash/stock-recovery.zip
# 触摸 "Reboot system now"
```
> 数据说明：以上两种操作**只写 boot 分区，不清除 /data 用户数据**（应用、书籍、设置均保留）。

## 目录说明

```
boot/stock-boot.img        原厂 boot 镜像（21MB，救砖基准）
boot/magisk-boot.img       Magisk v26.4 修补后的 boot（systemless，KEEPVERITY=false）
flash/magisk-root.zip      已 testkey 签名，可直接 sideload 刷入 root
flash/stock-recovery.zip   已 testkey 签名，可直接 sideload 刷回原厂
kernel/symbols.txt         内核 kallsyms 符号表（91660 个，基址 0xc0008000）
tools/Magisk-v26.4.apk     Magisk 管理器（Android 8.1 兼容稳定版）
tools/extract_boot.py      Android boot 镜像解包脚本（提取 kernel/ramdisk）
tools/signing/             整文件签名工具：signapk.jar + AOSP testkey + 刷机模板
research/                  临时 root 研究源码（CVE-2019-2215 arm32 尝试，见 NOTES.md）
NOTES.md                   完整研究记录（漏洞、符号偏移、架构障碍、最终方法）
```

## 自行重新修补 boot（OTA 后或换 Magisk 版本）

boot 镜像必须来自**本机**（勿用他机镜像）。取本机 boot：
```bash
# 方法：recovery sideload 一个 dump ZIP（mount /system + dd boot→/system/bimg.img）
# 参考 tools/signing/flash-template-META-INF 的 updater-script 改写：
#   mount("ext4","EMMC","/dev/block/by-name/system","/system");
#   run_program("/system/bin/toybox","dd","if=/dev/block/by-name/boot","of=/system/bimg.img");
# 刷回系统后 adb pull /system/bimg.img boot.img
```
设备端修补（需 Magisk APK 内的 magiskboot/magiskinit/magisk32/busybox/stub.apk + boot_patch.sh/util_functions.sh）：
```bash
adb push <上述文件> boot.img /data/local/tmp/magisk/
adb shell
cd /data/local/tmp/magisk
chmod 755 magiskboot magiskinit magisk32 busybox
./busybox --install -s .
export BOOTMODE=true MAGISKBIN=$PWD TMPDIR=$PWD PATH=$PWD:$PATH
sh boot_patch.sh boot.img        # 产出 new-boot.img
```
打包签名（**必须用 signapk 整文件签名，apksigner v1 不被 recovery 接受**）：
```bash
# 把 new-boot.img 作为 boot.img 放入刷机模板 ZIP 根目录，然后：
java -jar tools/signing/signapk-1.0.jar -w \
  tools/signing/testkey.x509.pem tools/signing/testkey.pk8 \
  unsigned.zip signed.zip
# 注意：signapk 需 Java 8。Java 9+ 会报模块/NoSuchMethod 错误。
# Apple Silicon 可用 Temurin 8 x86_64 经 Rosetta：arch -x86_64 <java8> -jar ...
```

## 技术摘要

- **确认漏洞**：CVE-2019-2215（binder UAF）存在，可泄漏 `task_struct`；CVE-2020-0041 补丁级别亦早于修复。
- **为何临时 root 失败**：本机**单核** + `CONFIG_CPU_SW_DOMAIN_PAN` + `CONFIG_HARDENED_USERCOPY`，
  使常规 arm32 利用（LE1/kangtastic/BlueFrost）失效——
  `pipe_write` 用无检查原子拷贝可读内核，`pipe_read` 带检查写内核 EFAULT，
  `import_iovec` 对 `iov_base` 做 `access_ok`；改 `addr_limit` 需内核写、内核写又需先改 `addr_limit`（死结）。
- **最终方案**：Magisk v26.4 永久 root（systemless，数据无损），经 test-key recovery sideload 刷入。
- 关键内核符号偏移见 `NOTES.md` 与 `kernel/symbols.txt`（如 `selinux_enforcing=0xc130ec98`、`init_cred=0xc11135f8`）。

## 致谢
- [qwerty12/inkPalm-5-EPD105-root](https://github.com/qwerty12/inkPalm-5-EPD105-root)：同平台（全志 B300）test-key recovery 取 boot / 刷机方法。
- [topjohnwu/Magisk](https://github.com/topjohnwu/Magisk)：systemless root。
- Blue Frost Security / Project Zero：CVE-2020-0041 / CVE-2019-2215 研究。

## License
本仓库整理的内容遵循各自原始许可：Magisk 为 GPLv3，AOSP testkey/signapk 为 Apache-2.0，
qwerty12 模板按其仓库许可。研究源码仅供学习研究，请勿用于非法用途。