# 墨案 SR9 救机成功经验指南（实测验证）

> 本指南汇总一台 Moaan SR9（EPD101 / virgo-perf1 / 全志 B300 / Android 8.1 / 固件 20220624-200518）
> 从「Magisk 模块导致卡开机」到「完全恢复 + 数据无损 + Root 可用」的**实测成功路径**与**踩坑清单**。
> 目的：让其他用户/Agent 直接走通的路，不再重复弯路。
> ⚠️ 同商品名不保证主板/分区/签名/镜像兼容。寄存器地址、短接点、复位命令**仅限本机型实测**，勿照搬到其他设备。任何写入都有风险，先备份。

---

## 一、成功救机总流程（照这条走）

```
卡开机(USB前卡死,adb够不到)
   │
   ├─ 拆机 → 断电池排线 → 短接 UBOOT+GND 测试点 → 插USB冷启动 → 进 FEL
   │
   ├─ 【关键】FEL 下写 RTC GP6=0x5C → 热复位 → 进【本机原厂 Recovery】触摸菜单
   │        （不要加载外机 u-boot！见踩坑①）
   │
   ├─ Recovery 选 "Apply update from ADB" → adb sideload flash/stock-recovery.zip
   │        → 刷回原厂 boot → 设备正常进桌面（数据保留，Magisk 暂失效）
   │
   ├─ 进系统后：备份并删除坏模块 /data/adb/modules/<坏模块>（含 modules_update 同名）
   │
   └─ 再 sideload flash/magisk-root.zip 恢复本机正式 Magisk 26.4 → Root 恢复，坏模块已除
```

**核心转折**：原厂 boot 先让设备开机，但**坏模块文件仍在 /data**。必须先删模块，再换回 Magisk boot，否则故障重现。

---

## 二、关键技术细节（本机型实测）

### 1. 进 FEL（外部按键进不了，必须拆机）
- 本机**无音量键**；底部无标志小孔是**复位键，不是 FEL 触发键**，外部进不了 FEL。
- **唯一可靠入口**：拆机 → **断开电池排线** → 等 30 秒 → 镊子**短接主板 "UBOOT" 圆点 + 其下 "GND" 圆点保持** → **插 USB**（纯 USB 冷供电，别按电源键）→ 进 FEL。
- FEL 枚举：**VID 0x1F3A / PID 0xEFE8**，全速 12Mbps。`sunxi-fel ver` 返回 `soc=00001755(B300)`。
- **必须断电池冷启动**：电池连着时 BootROM 不冷启动，短接无效。
- 用**好的 A-to-C 数据线直连 Mac**（转接/劣质线导致 bulk 传输失败）。

### 2. 【最关键 breakthrough】FEL → 本机原厂 Recovery（不用外机 u-boot）
- SR9 原厂内核 `sunxi_reboot_callback` 把 `recovery`/`boot-recovery` 映射为 **0x5C**。
- 在 FEL 下：
  ```sh
  sunxi-fel writel 0x07000118 0x5C    # RTC GP6 寄存器 = 一次性 Recovery 请求
  sunxi-fel readl 0x07000118          # 读回确认 0x5C
  # 触发热复位（看门狗配置 0x030090B4=1, 模式 0x030090B8=0；GP6 写入后热复位）
  ```
- 热复位后进入**本机原厂 Recovery 完整触摸菜单** → 选 "Apply update from ADB" → sideload。
- **FEL 只用来找回恢复入口，实际安装由本机 Recovery 完成。** 不需要外机 u-boot/DTB/fastboot。
- 注意：`sysrecovery` 是另一种模式，勿与 `recovery`(0x5C) 混用。

### 3. 刷原厂 boot 恢复启动
- `adb sideload flash/stock-recovery.zip`（test-key 签名，脚本只写 `/dev/block/by-name/boot`）。
- 成功标志：Recovery 本轮最末显示 `script succeeded: result was [t]` + `Install from ADB complete.`，重启进桌面。
- **数据保留**（只写 boot，不擦 /data）。

### 4. 删坏模块 + 恢复 Root
- 进系统后（原厂 boot 无 Magisk）：备份并删除 `/data/adb/modules/<坏模块>` 与 `/data/adb/modules_update/<坏模块>`。
- 再 `adb sideload flash/magisk-root.zip` 恢复**本机已验证的正式 Magisk 26.4 boot** → Root 恢复。
- 删除前后 boot 分区哈希应一致（模块在 /data，不在 boot）。

---

## 三、踩坑清单（别再做这些）

| # | 弯路 | 实测结论 / 正确做法 |
|---|---|---|
| ① | **加载外机（PocketBook）u-boot/DTB 想进 fastboot** | 外机 u-boot 与 SR9 板级不匹配，exe 后**进不了 fastboot**（USB 仍 FEL）。**改用 RTC GP6=0x5C 进本机原厂 Recovery**，别在外机引导上耗时。 |
| ② | **想在 Recovery 里停用/删除 /data 的模块** | Android 8.1 Recovery 的 **SELinux 策略禁止访问 /data**（`cannot open data (13)` EACCES）。自制 disable 程序两版都失败。**别从 Recovery 改 /data；先刷原厂 boot 进系统再删模块。** |
| ③ | **boot0/SPL 写到 SRAM 0x20000** | 覆盖 FEL BootROM 工作区（scratchpad 0x27e00 在该区），chunk0 OK 后续全 FAIL。**fes1 写 0x28000**（FEL 区上方）。 |
| ④ | **sunxi-fel 大块 bulk 写入** | 默认 512KB 块卡死端点。**改 4KB 小块 + 30s 超时**，分块多次独立 write。 |
| ⑤ | **先 exe u-boot 再加载其他组件** | exe 会破坏 FEL USB，后续 write 全 FAIL。**先加载全部组件，最后才 exe。** |
| ⑥ | **用文件名带 safe/once 的"安全模式过渡镜像"** | 触发 `WindowManagerService.detectSafeMode` 反复崩溃，进不了桌面。**别用此类镜像当救援包**；直接用本机正式 Magisk 镜像。 |
| ⑦ | **凭屏幕画面/ADB在线/验签成功判断状态** | 墨水屏断电仍显示旧 logo；传输完成≠验签通过≠安装成功≠能开机，是**四个不同结果**。看 Recovery **本轮最末**日志 + `sys.boot_completed` + 进程稳定性。 |
| ⑧ | **反复断电/刷写试错** | 一次慢启动中 f2fs 因 `sudden-power-off` 自检耗时 42 秒属正常。先只读复核，别盲目重刷。 |
| ⑨ | **误选 Factory data reset** | 过渡系统崩溃可能出现 `Try again / Factory data reset`。**选 Try again 保数据**，别误清数据。 |
| ⑩ | **临时 root（CVE-2019-2215）在本机** | 单核 + SW_DOMAIN_PAN + HARDENED_USERCOPY 使现成 arm32 利用失效，**不可行**。直接走 Magisk 永久 root。 |

---

## 四、文件与哈希（本机实测核对）

| 文件 | SHA-256 | 说明 |
|---|---|---|
| `boot/stock-boot.img` | `115e6e0c09be7f8ec4c9dd3765bb2b8b742f2f0eab73301e76e2fae54dc83b80` | 原厂 boot（21,344,256B） |
| `boot/magisk-boot.img` | `eca371ca023e82898bb19fd32e6c3821243605d4c29d347a6e287771482d2932` | Magisk 26.4 修补 boot |
| `flash/stock-recovery.zip` | `762a412b95f66ad4aa11c13b5254303b28c980a35b0c91670add215df3c609ed` | 刷原厂 boot（只写 boot） |
| `flash/magisk-root.zip` | `e507c1659979fe5786da0094d32c6ef4dde7c6ee58ea52aeb9a81ea6d569563d` | 刷 Magisk root（只写 boot） |

- 两个 ZIP 是**项目打包文件，非厂商完整固件**；脚本目标均为 boot。
- `stock-recovery.zip` 名字易误解：它**不重装 recovery 分区**，不能修损坏的 Recovery，设备进不了 sideload 时无法直接用。
- test-key 被本机接受≠引导加载器已解锁≠任意同型号可用。
- 内核符号见 `kernel/symbols.txt`（基址 0xc0008000）。

---

## 五、恢复后最值得做的优化（实测有效）

**关闭开发者选项「不保留活动」**（`always_finish_activities` 1→0）——本机最大改善：
| 往返测试(预热后每组5次) | 改前中位数 | 改后中位数 |
|---|---:|---:|
| 显示设置→桌面 | 1801 ms | 505 ms |
| 桌面→显示设置 | 452 ms | 264 ms |

改前离开页面强制销毁，改后保留页面。**通过系统设置界面改**（直接改数据库曾出现数值变但行为不变）。若原本已关则无需动。

其他（单项测试、可回退）：KOReader 全刷间隔/自动保存、前光档位、息屏时长、离线待机基线。**不装常驻优化模块、不改 boot/system/SELinux/充电阈值、不批量停包、不恢复出厂。**

---

## 六、给接手者的约定
1. 先分清历史与现场：旧文档的"当前状态/进程号/候选方案"可能失效，先只读复核。
2. 优先保数据：能进桌面先备份书籍/批注/设置；不为复现旧故障重装模块/重刷/重启。
3. 一次只改一个可回退项；分区写入/拆机/删除/恢复出厂需另行明确授权。
4. 用真实阅读任务验收（桌面切换/搜书/翻页/返回/唤醒），没测到的收益不承诺。
5. 公开分享只留必要证据，不上传个人书籍/账号/序列号/完整日志/设备备份。

**验收标准：能稳定阅读，出问题能退回已知可用状态。最有价值的经验——原厂系统恢复后先停下核实旧模块状态，再决定是否继续。**

> 详细原始记录见 `SR9_RECOVERY_HANDOFF.md`。本指南为面向用户的成功经验提炼。