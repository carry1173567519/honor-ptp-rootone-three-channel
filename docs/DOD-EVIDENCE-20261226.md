# DoD / E5 现场快照 — 2026-12-26（只读采集）

采集方式：Android 根 shell 只读命令；未 kill 任何驻留进程、未修改内核状态。
本快照对应 2026-12-26 12:05 的 143204 app 域成功启动（KernelSU 官方）之后的同一 boot。

## 基本状态

| 检查项 | 输出 |
|---|---|
| `uname -r` | `6.6.139-android15-8-g160d27909d27-abogki586174352-4k` |
| `boot_id` | `5ea68942-4e2c-4172-ba2a-d16ce9905cef` |
| `/proc/uptime` | `7003.05 41192.36`（> 300s 稳定要求） |
| `getenforce` / `/sys/fs/selinux/enforce` | `Enforcing` / `1` |
| `/proc/sys/kernel/kptr_restrict` | `2`（已恢复基线） |
| `/sys/kernel/tracing/tracing_on` | `0` |
| `/proc/sys/kernel/panic_on_oops` | `0`（见下方 E5 说明；配置默认值 1，重启恢复） |
| `/proc/modules` | `kernelsu 192512 3 - Live` |
| `su -c 'id -u'` | `0` |
| `su -c cat /proc/self/attr/current` | `u:r:ksu:s0` |
| `su -c grep ^CapEff /proc/self/status` | `CapEff: 000001ffffffffff` |
| `/data/adb/ksud` | `-rwxr-xr-x root root 5586576` |
| `/data/adb/ksu/bin/su` | `-> /data/adb/ksud` |
| `/data/adb/ksu/bin/ksud` | `-> /data/adb/ksud` |
| `ksud debug info` | `version: 32777 / flags: 0x5 / uapi_version: 7 / features: 0x7 / lkm: true / bundled: false / late_load: true / runtime_mode: late-load / pr_build: false` |
| tracefs synthetic | 仅系统默认 `enable/filter/rss_stat_throttled/suspend_resume_minimal`，无 `kst` 等残留 |
| 驻留进程 | `libuar_hybrid` pid 13568；`kfd-hold0..2` pids 13571–13573；`libuar_helper` pid 14105；`hb-root-hold` pid 14424；`com.rootone.app` 存活 |

## E5 说明

- `panic_on_oops=0` 是 143204 helper 的**有意 `leave_safe_reboot`**：防止 shutdown/被杀时 `hb-root-hold`
  关闭危险 fd 触发 Oops 导致二次 panic 重启；该值由内核配置 `CONFIG_PANIC_ON_OOPS_VALUE=1` 的默认值
  经 helper 临时关闭，用户**手动重启后恢复 1**。未重启前不要手工写回 1。
- `selinux_state.enforcing` 已恢复为 1（KernelSU late-load 自动恢复 Enforcing）。
- `kptr_restrict` 已恢复为 2；`tracing_on=0`，hist/synthetic 清理干净（成功日志 `FINAL STATE enforce=1
  tracing_on=0 hist_left=0 synth_left=0`）。
- 驻留 holder 进程必须保持存活，**严禁 kill/强杀 Root One**；重启后自然清除。

## 尚未完成的 DoD / 测试矩阵项

- DoD #9 Manager UI 握手、#10 Crowning manager dmesg 独立复核（本次 dmesg 读取无输出）
- DoD #13 网络连通性检查
- 规范 §10 T1–T9（尤其 T2 幂等、T5 重启复测、T7 错 Profile 拒绝、T9 驻留保护护栏）
- 因此 143204 目前仍按规范保守标 `offline-verified`，不标 `verified-local`。
