# 按《跨内核版本通用适配规范 AI v3.0》的合规映射

本文件把 `honor-ptp-rootone-three-channel` 的四条 Root One 通道按 v3.0 规范逐项登记，便于后续从
`offline-verified` 升级为 `verified-local`。

## 1. 目标指纹（G0/G1 基线）

| 字段 | 值 |
|---|---|
| `<REL>` | `6.6.139-android15-8-g160d27909d27-abogki586174352-4k` |
| `<BOOT_SHA>`（boot_b.img） | `978916a368013424f935fd90e1aeee6fd21ea9ead7dd97a2cf1d4f306a3814d9` |
| `<KSHA>`（解压 kernel Image） | `3f2de73fb1269464bfbdbfe8eff52a5f5525741abd1c925c281ccaa881533ba77` |
| 设备 | HONOR PTP-AN00（Magic7 系列），Android 17，arm64，4K 页 |
| KMI token / ksud KMI | `android15-8` / `android15-6.6` |
| `_text` 链接地址 | `0xffffffc080000000` |
| BTF | present（boot 内 `.BTF` 与仓库 profile 同源） |
| KALLSYMS | `KALLSYMS_ALL=y`，layout post_6_4 |
| 关键 CONFIG | `UHID=y, HID_WACOM=y, HID_NINTENDO=y, HIDRAW=y, INPUT_UINPUT=y, UNIX=y, IPV6=y, FUTEX=y, FUTEX_PI=y, HIST_TRIGGERS=y, KPROBES=y, PERF_EVENTS=y, BPF_SYSCALL=y, CFI_CLANG=y, KASAN_HW_TAGS=y, KFENCE=y, PANIC_ON_OOPS=y, INIT_ON_ALLOC_DEFAULT_ON=y, SLAB_FREELIST_RANDOM=y, MODULE_SIG_FORCE 未开（无 sig_enforce 符号，pure mode）, STATIC_USERMODEHELPER=y + PATH=""` |
| 注意 | `CONFIG_FUTEX_PRIVATE_HASH` 不存在（`futex_hash_allocate/futex_hash_free` 符号未出现）→ 80775 不适用；`CONFIG_RANDOM_KMALLOC_CACHES` 未开 |

## 2. 四条通道的验证标签（双轨）

| 通道 | P 分支 | 本规范 label | external_evidence | 说明 |
|---|---|---|---|---|
| 99490 credload | P-UHID-MEMCPY | `offline-verified` | —（历史本地日志） | 原始 Root One 1.7 通道，历史真机日志成功；未按 v3.0 G0–G9/T1–T9 完整归档，暂不升 `verified-local` |
| 97935+99163 | P-TRACE-UAF | `offline-verified` | `external-log`（fvhfn-ai 原链） | 多管理器引擎改动为离线核对；官方 KernelSU 路径未真机全链测试；历史 11 次干净启动 1 次 panic 风险已注明 |
| 143204+143466 | P-UAR-TCP | `offline-verified` | —（本机 2026-12-26 12:05 成功日志 + 7003s 后 DoD 快照） | 设备端全链成功并有 300s+ 稳定性快照；按规范仍缺完整 G0–G9/T1–T9、负向测试与重启复测，保守不写 `verified-local` |
| 99491 备用 | P-VENDOR-CHAIN | `offline-verified` | `author-claimed`（GTPro-TempRoot 同 REL 移植） | 复用 GTPro 源码（musl 重编），改用官方 KernelSU 3.3.2 提取的 LKM 与 patched ksud，**五元组与上游 3.3.1 不同**；未真机测试，exploit_enabled=false |

> 规范 §0.2 铁律：外部作者日志/声明不得直接写进 `verified-local`；`<REL>` 相同不等于 `<KSHA>` 相同；
> `kernel_sha256` 变化即失效重验；禁止伪造升级。

## 3. 五元组与 plan/profile

每条通道均提供 `spec/profile-6.6.139-g160-<id>.json` 与 `spec/plan-6.6.139-g160-<id>.json`：

- `verified` 五元组：`kernel_sha256` / `p_route_id` / `l_module_or_bundle_sha256` / `manager_flavor_and_uapi` / `ksud_sha256`
- `routes`：`p / l_slide / l_obj / k / load_policy` 单一主分支 + `fallback: null`
- 未知偏移按规范写 `null` 并 `PLACEHOLDER`，不用 0 冒充
- `exploit_enabled=false`（`buildable=true`，需用户首测确认后由执行器置 true）
- 每条 plan 含 `window_contract`、`verify`（RootVerifier）、`e5_restore_items`、`allow_soft_reboot=false`

关键五元组哈希：

| 通道 | bundle/引擎 SHA-256 | manager/uapi | ksud SHA-256 |
|---|---|---|---|
| 99490 | cve99490-cred `f41f7932430c0fce805a6b7c14a1c6202e6cff08a8fb919a3344c12b47843b6d` | multi（official/nova:7） | 当前 `/data/adb/ksud` `81b54d6b96df7417c2338c75e4baced10485df2bb90912a0fd598b71055cf45a` |
| 97935 | cve97935 多管理器引擎 `250c0eb8206710636c32e8499f7bc81dde3c8d3b7fbd978d7b5ab89dc8cd3d3a` | selected（official:7） | 运行时从管理器 APK 提取 |
| 143204 | libuar_hybrid `83d50dbd6083adecee1ff46fe8e9fbd6c409ed231461320471657d48a6b7ffad` | official:7 | `81b54d6b96df7417c2338c75e4baced10485df2bb90912a0fd598b71055cf45a` |
| 99491 | cve99491 `c9f6d5030316dee6d40f93c1f04fa6cc0fb3f3b60fc975f68bff3d09c0b206b9` | official:7（3.3.2） | patched `ce66ee5a33edc78f0d542415d57c2ba73f6602c59ab2a8a47e4eb3c1ede93722` |

## 4. DoD 与本次设备快照

2026-12-26 采集的只读设备状态见 [`DOD-EVIDENCE-20261226.md`](DOD-EVIDENCE-20261226.md)。摘要：

- 同一 boot_id `5ea68942-4e2c-4172-ba2a-d16ce9905cef`，`/proc/uptime = 7003.05s`（> 规范 300s 稳定要求）
- `getenforce = Enforcing`（enforce=1）；`kptr_restrict=2`；`tracing_on=0`；tracefs synthetic 仅系统默认项
- `/proc/modules`: `kernelsu 192512 3 - Live`
- `su -c id -u` = 0；`/proc/self/attr/current` = `u:r:ksu:s0`；`CapEff: 000001ffffffffff`
- `/data/adb/ksud` 及 `ksu/bin/{su,ksud}` 双软链齐；`ksud debug info`：version 32777, uapi_version 7, lkm true, late_load true, runtime_mode late-load
- 驻留 holder 全部存活：`libuar_hybrid` (13568)、`kfd-hold0..2` (13571–13573)、`libuar_helper` (14105)、`hb-root-hold` (14424)
- **E5 特殊项**：`panic_on_oops` 当前为 0，这是 143204 helper 有意保留的 `leave_safe_reboot`（避免关机/进程退出时关闭危险 fd 的 Oops 触发二次 panic 重启）；该内核配置默认 `CONFIG_PANIC_ON_OOPS_VALUE=1`，用户手动重启后恢复 1。**严禁在未重启前手工写回 1**。

### 仍缺的 `verified-local` 条件

1. 完整 G0–G9 `phase-<n>.json` 记录与路由决策矩阵归档；
2. T1–T9 测试矩阵（含 T2 幂等、T7 错 Profile 拒绝、T9 驻留保护护栏、T5 重启后无残留 + 重跑）；
3. DoD #9 Manager UI 握手 / #10 Crowning manager dmesg 独立复核、#13 网络连通性检查；
4. 143204 重启复测（确认重启后无临时 root 残留，且 143204/其他通道可在新 boot 重复成功）；
5. 99491 的真机首测（当前五元组与上游 3.3.1 不同，必须重新过 G3–G7）。

## 5. P/L/K 与窗口/原语分类

| 通道 | P 分支 | L_slide | L_obj | K | 写原语分类（规范 §5.1(2)） | 窗口注意 |
|---|---|---|---|---|---|---|
| 143204 | P-UAR-TCP | L-VMSPLICE-USERPAGE | internal | K-DYN-CARVE | u32 原子加减写（sock_ofree/sock_rfree） | `park_required_after_hit=true`；驻留进程不可 kill |
| 97935 | P-TRACE-UAF | L-TRACEFS-CALLSITE | L-ALLOC-TRACE | K-DYN-CARVE | `atomic64_add` 16B/次 + AVC allowed 位 `|=` | 全程 Enforcing，不写 selinux_state；同 boot 不可重复 |
| 99490 | P-UHID-MEMCPY | L-TRACEFS-CALLSITE | internal | K-DYN-CARVE | fixed_memcpy | 历史通道，需补完整 E5/DoD 归档 |
| 99491 | P-VENDOR-CHAIN | L-TRACEFS-CALLSITE | internal | K-TEMPLATE-PATCH | 受限 8 字节写（input_value） | 单次 `init_module`；硬门只接受本 REL |

## 6. 规范硬规则的执行状态

- 仅自有设备/授权测试：本仓库为自有 PTP-AN00 研究。
- 不自动重启/不软重启：本仓库脚本未调用 reboot / ksud soft-reboot / sysrq。
- `allow_soft_reboot` 在全部 plan.json 固定 `false`。
- 不擅自换路：`fallback: null`，未通过用户确认不换漏洞/LKM flavor/loader。
- 第三方二进制与隐私：已脱敏；未包含签名 keystore；GPL/MPL 来源与 LICENSE/NOTICE 已保留。
- 不夸大验证：全部通道保守标 `offline-verified`，待补 G8/G9 后再升级。
