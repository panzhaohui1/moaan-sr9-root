# Moaan SR9 临时 Root 研究记录

## 设备
- 墨案 Moaan SR9 (EPD101)，product/device = virgo-perf1
- SoC: 全志 Allwinner B300 (sun8iw15)，**单核** Cortex-A7，arm32 (armeabi-v7a)
- Android 8.1.0 (SDK 27)，内核 **4.9.56**，安全补丁 **2018-07-05**
- build: MAS_EPD101_L61M101_V35_220624，**test-keys**，user，ro.secure=1 ro.debuggable=0
- SELinux: Enforcing（cmdline 是 permissive，被墨案框架运行时切到 enforcing）
- 关键配置: CONFIG_VMSPLIT_3G=y PAGE_OFFSET=0xC0000000, CONFIG_CPU_SW_DOMAIN_PAN=y,
  CONFIG_HARDENED_USERCOPY=y, CONFIG_DEBUG_RODATA=y, CONFIG_SYSVIPC **未开**, CONFIG_KEYS=y,
  CONFIG_THREAD_INFO_IN_TASK **未开**, CONFIG_KALLSYMS_ALL=y, CONFIG_ANDROID_BINDER_IPC_32BIT=y
- /data = f2fs **nosuid,nodev**（不能用 setuid 交付 root）
- 分区: boot=mmcblk0p4 system=mmcblk0p5 recovery=mmcblk0p8
- recovery 接受 **AOSP testkey** 签名 ZIP（otacerts.zip 已确认）

## 已确认漏洞
- **CVE-2019-2215** (binder UAF) 存在：已成功泄漏 task_struct 内核指针。
  binder_thread 布局与 Android 8.1 通用版一致: size=0x134, wait@0x50, task@0x130。
- CVE-2020-0041 (binder OOB write) 补丁级别也早于修复，理论存在。

## boot.img 与符号（已提取）
- 通过 `adb reboot recovery` → 触摸 "Apply update from ADB" → `adb sideload sr9_dump.zip`
  (qwerty12 test-key 签名 ZIP，mount /system + dd boot→/system/bimg.img) → 触摸 "Reboot system now"
  → `adb pull /system/bimg.img boot.img`。boot.img 21344256 字节。
- kernel.img = 未压缩 ARM Image（19722240 字节），kallsyms 直接可提取。
- 工具: `.venv` 内 vmlinux-to-elf / kallsyms-finder。symbols.txt = 91660 符号。vmlinux.elf 可反汇编。
- **内核基址 0xc0008000**。关键符号:
  | 符号 | 地址 | 偏移 |
  |---|---|---|
  | stext/_text | c0008000 | 0 |
  | commit_creds | c0146994 | 13e994 |
  | prepare_kernel_cred | c0146fa8 | 13efa8 |
  | proc_douintvec | c012e1dc | 1261dc |
  | pipefifo_fops | c0b102a8 | b082a8 |
  | init_task | c110d5c0 | 11055c0 |
  | init_nsproxy | c1113514 | 110b514 |
  | init_cred | c11135f8 | 110b5f8 |
  | modprobe_path | c1112f4c | 110af4c |
  | sysctl_table_root | c1129e14 | 1121e14 |
  | core_pattern | c11299bc | 11219bc |
  | selinux_enabled | c113a5b0 | 11325b0 |
  | selinux_enforcing | c130ec98 | 1306c98 |

## 架构障碍（为何常规 arm32 利用失败）
1. **单核**：LE1/Sonim 的 readv clobber 靠多核忙等竞态，单核无法命中（80 次全失败）。
   确定性管道握手也不行：pipe_read 已读数据后管道空即短读返回，不阻塞。
2. **SW_DOMAIN_PAN + HARDENED_USERCOPY**：uaccess 写内核被拦。
   - pipe_write 用 memcpy_from_page（无检查原子拷贝）→ 读内核成功（leak 可用）。
   - pipe_read 用 copy_page_to_iter（带检查）→ 写内核 EFAULT（clobber 失败）。
   - writev 的 import_iovec 对每个 iov_base 做 access_ok → iov[12] 初始设内核地址被拒。
   - 改 addr_limit 需内核写，内核写又需先改 addr_limit → **死结**。
3. binder UAF 的 unlink 只写固定 head 地址到固定 slab 位置，无法直接任意写。

## 可行路线：Blue Frost CVE-2020-0041 arm32 移植
- 其写原语是 binder 驱动**内核态 OOB 写**（node_write8），不走 uaccess，绕开死结。
- 任意读: 腐蚀 file->f_inode + ioctl(FIGETBSZ)；任意写: 伪造 sysctl 节点 (proc_douintvec)。
- 源码 bluefrost/lpe/src/ (4106 行 arm64)。需移植: 32 位 binder 结构、struct 偏移、
  phys_to_virt 改 arm32 (PAGE_OFFSET)、去掉 memstart_addr(arm64 专用)。
- 所需符号已全部提取（见上表）。

## 交付方式（/data nosuid）
- 不用 setuid。提权后启动**内存常驻 root shell 守护进程**监听 127.0.0.1:31337，
  `adb forward tcp:31337 tcp:31337` 后从 Mac 连接 → 临时 root（重启失效）。

## 编译
- NDK: /opt/homebrew/share/android-commandlinetools/ndk/26.1.10909125
- CC: armv7a-linux-androideabi21-clang，**动态链接**（静态会触发 bionic TLS 对齐错误）。

## ✅ 最终成功：Magisk 永久 root（数据无损）
临时 root 移植放弃（架构障碍），改走同平台已验证的 Magisk 路线，成功：
1. 设备端修补 boot：推送 Magisk v26.4 的 magiskboot/magiskinit/magisk32/busybox/stub.apk
   + boot_patch.sh/util_functions.sh 到 /data/local/tmp/magisk，`busybox --install -s .`，
   `BOOTMODE=true PATH=... sh boot_patch.sh boot.img` → new-boot.img（KEEPVERITY=false）。
2. 签名刷机 ZIP：boot_patched.img 作为 boot.img 加入 kernel_flashing_template.zip
   （updater-script: package_extract_file("boot.img","/dev/block/by-name/boot")），
   用 **原版 signapk -w + Java8(x64 经 Rosetta)** 整文件签名。
   - 关键坑：Java26 跑 signapk 报模块/NoSuchMethod 错；openjdk@8 brew 需 x86_64 装不了；
     **apksigner v1 JAR 签名不被 recovery 接受**，必须 signapk -w 整文件签名（comment 1738B，
     "signed by SignApk" 前缀，footer b806ffffca06）。Temurin8 x64 经 `arch -x86_64` 运行。
3. `adb reboot recovery` → 触摸 "Apply update from ADB" → `adb sideload sr9_magisk_signed.zip`
   → 触摸 "Reboot system now"。
4. 安装 Magisk-v26.4.apk（初始化授权策略，否则 su 返回 Permission denied）。
5. 验证：`su -c id` = uid=0 context=u:r:magisk:s0；magisk 26.4:MAGISK:R(26400)。
   数据完整（12 个第三方应用、/sdcard 书籍文档均在）。已清理 /system/bimg.img 与测试残留。
- 应急刷回原厂：sr9_stock_recovery.zip（同法 sideload）。
- 交付物：boot.img(原厂) boot_patched.img sr9_magisk_signed.zip sr9_stock_recovery.zip
  symbols.txt vmlinux.elf Magisk-v26.4.apk。