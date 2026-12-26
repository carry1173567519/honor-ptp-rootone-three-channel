# HONOR PTP-AN00/AN10 · 6.6.139 · Root One 三通道 Root 研究

本仓库是 **HONOR PTP-AN00 / PTP-AN10（Magic7 系列，Android 17，内核
`6.6.139-android15-8-g160d27909d27-abogki586174352-4k`，4K 页）** 上对
Root One 1.7 进行三通道改造与适配的完整研究记录、源码、二进制、APK 与实测日志。

> 仅用于自有设备、安全研究与学习。所有 root 仅本次开机有效（late-load LKM），
> 重启即失效；请勿用于非授权设备。

## 三条 Root 通道

| 通道 | 漏洞链 | 入口 | 是否需要 Shizuku | 管理器支持 | 实测 |
|---|---|---|---|---|---|
| 99490 | CVE-2026-99490 credload（原 Root One 通道，保留） | shell uid 2000 | 需要 | 5 个管理器 flavor 资产 | Root One 原始日志已验证 |
| 97935 | CVE-2026-97935 tracefs hist UAF + CVE-2026-99163 kread | shell uid 2000 | 需要 | 原生 Nova；本仓库适配为从所选管理器 APK 动态提取 ksud/manager.ko，支持 Nova / KernelSU 官方 / Next / FinaSU / BakaSU | Nova 路径原仓库验证；多管理器为离线验证（ko 干跑 PATCHED=242 MISSING=0） |
| 143204 | CVE-2026-143204（vmsplice 页泄漏）+ CVE-2026-143466（stale pinet6 → sock_ofree 写原语）+ UMH/late-load helper | **app 域无特权（untrusted_app，seccomp=1）** | **不需要** | helper 读取 `KSU_PACKAGE`，支持 KernelSU 官方 / SukiSU Nova（混淆 lib 回退）/ FinaSU / KernelSU-Next / BakaSU | **2026-12-26 12:05，KernelSU 官方（me.weishu.kernelsu）首次全链成功**，日志见 `logs/rootone/rootone-20261226-120539.log.txt` |

## 关键适配与修复

### 1. Root One 三通道集成（`src/rootone_decompiled/`）
- 通道选择新增 `143204 · app 无特权`，三通道均可选；管理器选择恢复全部已安装 flavor。
- 143204 通道不再要求 Shizuku/Stellar，直接由 Root One 自身 app 进程执行。
- 二进制以 `lib/arm64-v8a/libuar_hybrid.so`、`libuar_helper.so` 打包，系统解压到
  `nativeLibraryDir` 后执行（避开 Android 10+ 对 app_data_file 的 W^X exec 限制）。
- profile 释放到 `filesDir/uar143204/profile.json`；marker、hybrid 日志同目录；
  写入前删除旧文件（规避只读残留 EACCES）。
- 环境注入：`HYBRID_HELPER/HYBRID_MARKER/HYBRID_LOG/KSU_PACKAGE/CVE143204_PROFILE`
  及 143204 完整参数（`LEAK_ATTEMPTS=32 GATE_ATTEMPTS=32 DELAY_US=28 ...`）。
- 轮询 marker，只有同时出现 `RESULT=KSU_LIVE` 与 `KSU_HELPER_DONE` 才判成功；
  写入 `armed_boot`（boot_id）防止同一 boot 重复执行；成功后不杀驻留进程。
- 失败日志带具体原因，并保留 uar 前 20 行及关键行、hybrid 日志尾部、marker 尾部。

### 2. CVE-2026-143204 app 域适配（`src/cve143204/`，diff 见 `docs/cve143204-local.patch`）
- 使用上游 2.5.1 route 8（hybrid）源码：Honor uid>=10000 `sched_setaffinity`
  被 vendor 钩子静默忽略的 CPU 分散适配、FUTEX/tracefs/perf/写原语等完整保留。
- **seccomp/SIGSYS 修复**：musl `accept()` 与 `accept4(..., flags=0)` 走 arm64
  `SYS_accept=202`，被应用 seccomp 以 `SIGSYS` 杀掉（rc=159）。将 3 处
  `accept(...)` 全部改为 `accept4(..., SOCK_CLOEXEC)`（走 `SYS_accept4=242`）。
- **静态链接改用 musl**：glibc 静态启动在 Android 应用 seccomp 下 `Bad system call`
  （rc=159），改用 musl 1.2.5 静态编译（`tools/build_143204_musl.sh`）。
- **多管理器 helper**：读取 `KSU_PACKAGE`；`find_ksud(package)` 优先
  `/data/app/*/<pkg>-*/lib/arm64/libksud.so`，找不到时回退扫描同目录最大 >1MB `.so`
  （适配 SukiSU Nova 的混淆名 `libqcetmsgjuw.so`）并复制到 marker 同目录 `ksud`；
  官方 KernelSU 不传 `--kmi`（由官方 ksud 自动探测），其余管理器使用推导的
  `android15-6.6`；`late-load --package-name` 传真实管理器包名。
- **Root holder/panic 防护**：保留上游 `hb-root-hold` / `kfd-hold*` fd holder，
  `ROOT_KEEPER=held held=1605 pids=3 errors=0`；panic_on_oops 临时关闭；
  late-load 后由 kernelsu.ko 自动恢复 Enforcing（最终 `ENFORCE_FINAL=1`）。

### 3. CVE-2026-97935 多管理器适配（`src/cve97935/`，diff 见 `docs/cve97935-local.patch`）
- 引擎新增读取 `bundle/meta` 的 `PACKAGE=`（默认 `com.sukisu.nova`），
  `ksu_userspace_stage()` 的管理器 resolve-activity / start-activity / monkey /
  force-stop / proc 扫描全部改用该包名。
- `dynload.c` 的 `ksu_stage_userspace()` 改为总是覆盖 `/data/adb/ksud`，
  避免切换管理器时因 ksud 体积相同而跳过替换。
- `run97935.sh` 支持 `CVE99491_FLAVOR` / `CVE99491_MANAGER` 解析
  `com.sukisu.nova / me.weishu.kernelsu / com.rifsxd.ksunext / me.yuki.fina / bakasu`，
  动态生成 `meta`（RELEASE/FLAVOR/ID/PACKAGE），日志与缓存改到可写目录。
- 引擎以 aarch64 交叉编译为 static-pie（938,016 B），放在 `assets/cve97935`。

## 实测成功记录（143204 + KernelSU 官方）

日志：`logs/rootone/rootone-20261226-120539.log.txt`

关键行：
```
Root 管理器: KernelSU 官方 (me.weishu.kernelsu)
[uar] STAGEA_SUCCESS stage=0 slide=0x1be8600000 page=0xfffffffe2c460f40 P=0xffffff8b1183d000
[uar] HYBRID_LAUNCH ...
[40.880] PERF_CRED_OK cred=0xffffff880ec03840 hits=3
[40.939] CRED_ALL_OK uid=0 euid=0 gid=0 egid=0 ci=15
[40.947] WRITE TIF_SECCOMP OK idx=15 val=00000000
[40.947] SECCOMP mode=2
[40.950] AFTER_SECCOMP Seccomp: 0
[40.954] HELPER_FORKED ... libuar_helper.so
[40.956] PARKED parent=13568 ci=17
KSUD_PATH=/data/app/.../me.weishu.kernelsu-.../lib/arm64/libksud.so
KSUD_VERSION_OUT=ksud 3.3.2-10-ga142d896 (uapi: 7)
ROOT_KEEPER=held held=1605 pids=3 errors=0 scan_errors=0 child_pid=14424
KMI=(auto) have=0
LATE_LOAD_LIVE t=220ms source=proc_modules ...
MODULE_LIVE_FINAL=1 kernelsu 192512 0 - Live ...
ENFORCE_FINAL=1
RESULT=KSU_LIVE line=kernelsu 192512 0 - Live ...
KSU_HELPER_DONE
✓ Root 已生效
```

## 目录结构

- `src/rootone_decompiled/` — Root One 1.7 三通道版反编译 Java 源码（jadx，含最终 MainActivity）
- `src/cve143204/` — 143204/143466 上游 2.5.1 源码 + 本仓库多管理器/accept4 适配（GPL-2.0）
- `src/cve97935/` — 97935/99163 上游源码 + 本仓库多管理器适配与 app-assets/run97935.sh
- `docs/` — 各漏洞细节、Root One 集成、构建测试、故障排查、diff patch
- `artifacts/apks/` — 原版/中间版/最终修复版 APK（最终版 `Root_One_1.7_3ch_fixed.apk`）
- `artifacts/binaries/` — musl 版 `uar-hybrid`、`uar-helper`、多管理器版 `cve97935` 引擎
- `artifacts/assets/` — profile、`run97935.sh`、kopatch/syms/hb-patchko 等
- `logs/rootone/` — Root One 全量运行日志（含各次失败与最终成功）
- `tools/` — 构建脚本
- `SHA256SUMS` — 关键产物哈希

## 复现与注意

1. 设备需为 `6.6.139-android15-8-g160d27909d27-abogki586174352-4k` 4K 页内核，且
   profile 与 `uname -r` 完全匹配。
2. 143204 必须**干净启动**（无 kernelsu / 无 su），运行期间保持 Root One 前台亮屏
   约 5–10 秒，不要强杀 App；成功后不要杀驻留 keeper 进程；同一 boot 只能跑一次。
3. 143204 历史上有 panic 风险（上游 2.5.1 已修复两类已知 panic 并回退 2.5.3/2.5.4
   的关机 carrier 方案），仍需自行评估风险。
4. 97935 多管理器版本仅完成离线验证（ko patch 干跑、manager ksud 提取路径检查），
   KernelSU 官方路径请先在干净启动上谨慎测试。
5. APK 签名密钥未入库；重新构建后如需覆盖安装请使用同一 keystore 签名。

## 上游致谢

- https://github.com/fvhfn-ai/CVE-2026-97935
- https://github.com/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged
- https://github.com/AwesomeHyper/CVE-2026-143204
- https://github.com/V4bel/UAR
- Root One 1.7（用户提供的原始 APK）
