# Root One 三通道集成说明

## UI 与状态
- 通道列表 `CHANNELS = {"99490","97935","143204"}`，名称与短标签同步显示在通道行。
- 选择 143204 时 `refreshStatus()` 不再显示 Shizuku 未连接阻塞，状态为
  “143204 · app 域通道 / 无需 Shizuku / ADB · 点击下方开始”。
- `onButton()` 在 143204 通道跳过 Shizuku 检查，直接 `startWork()`。
- 管理器选择仍按已检测到的已安装管理器列出全部 flavor；`FLAVOR_PKGS` 映射：
  `sukisu→com.sukisu.nova`、`official→me.weishu.kernelsu`、
  `next→com.rifsxd.ksunext`、`fina→me.yuki.fina`、`bakasu→运行时扫描包名`。
- 二次选择弹窗使用自定义深色卡片（圆角、选中描边+✓、副标题、取消按钮）。

## 143204 执行流程（MainActivity.runWork143204）
1. 目录 `filesDir/uar143204`；检查 boot_id 与 `armed_boot`，同 boot 拒绝重复。
2. 解析所选管理器包名；复制 `uar143204-profile.json` 为 `profile.json`（先删旧文件）。
3. 二进制从 `getApplicationInfo().nativeLibraryDir` 取：
   `libuar_hybrid.so`、`libuar_helper.so`（APK 打包在 `lib/arm64-v8a/`）。
4. ProcessBuilder 直接启动 app 域进程：
   `libuar_hybrid.so --profile <profile> --hybrid`
   环境：`HYBRID_HELPER/HYBRID_MARKER/HYBRID_LOG/KSU_PACKAGE/CVE143204_PROFILE/PATH`
   + `LEAK_ATTEMPTS=32 GATE_ATTEMPTS=32 DELAY_US=28 STORM_TIMERS=12000
   STORM_LEAD_US=25000 STORM_SEND_BEFORE_US=35 NO_ROT=1 PORT_SHIFT=0 STAGE_BANDS=1
   OLD_CPU=4 MORPH_CPU=3 V_CPU=5 Q_CPU=2 COOL_MS=0 FLUSH_GUARDS=4096
   LEAK_DRAIN_2K=18432 UAR_EXIT_ON_LEAK=1 UAR_FSYNC_BEFORE_SCAN=1 FLUSH_DIAG=1
   TIME_DIAG=1 DECOY=1 FILTER_PAY=610`。
5. 后台线程读取 stdout：前 20 行全记录，之后只记录关键行（STAGE/HYBRID/PARK/
   HELPER/KSU/ENFORCE/SECCOMP/CRED/FAIL/ERROR 等）。
6. 主线程每 200ms 轮询 marker：
   - 成功条件：`RESULT=KSU_LIVE` 且 `KSU_HELPER_DONE`；
   - 失败条件：`RESULT=KSU_NOT_LIVE` / `RESULT=KSUD_MISSING` /
     `KSU_PACKAGE_INVALID` / `KSUD_FIND_FAIL` / hybrid log 出现 `PARK reason=` /
     uar 提前退出。
7. 成功：追加 hybrid 日志尾部与 marker 尾部，状态“Root 已生效”，不杀驻留进程。
   失败：带具体原因写日志、追加尾部日志；不 kill 驻留进程（避免危险 fd 关闭 panic）。
8. `startWork()` 外层统一保存日志到 `Download/RootOne/rootone-yyyyMMdd-HHmmss.log.txt`。

## 失败日志可见性
- `fail(str, str2)` 记录 `失败: <str> · <str2>`。
- 143204 失败时额外把 `hybrid.log` 尾 1600 字符和 `marker.txt` 尾 1600 字符写入日志，
  方便直接定位（历史失败分析见 `docs/FAILURE-ANALYSIS.md`）。

## 其他通道
- 99490/97935 仍走 Shizuku `sh()`（与原版一致），解包 assets 到 `/data/local/tmp/rootone`，
  由 shell uid 2000 执行；97935 按所选 flavor 传 `CVE99491_FLAVOR` + `CVE99491_MANAGER`。
