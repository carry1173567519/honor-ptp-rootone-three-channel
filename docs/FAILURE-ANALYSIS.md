# 故障排查时间线（143204 第三通道）

以下均来自真实设备日志（`logs/rootone/`）。

## 1. app 私有目录 exec 被拒（W^X）
日志：`rootone-20261226-112217.log.txt`
```
Cannot run program "/data/user/0/com.rootone.app/files/uar143204/uar-hybrid":
error=13, Permission denied
```
原因：targetSdk 34 的应用在 Android 10+ 受 W^X 限制，不能 exec `app_data_file` 私有目录 ELF。
修复：二进制改名 `lib/arm64-v8a/libuar_hybrid.so`、`libuar_helper.so` 打入 APK，
系统解压到 `nativeLibraryDir`（`extractNativeLibs=true`），Java 从
`getApplicationInfo().nativeLibraryDir` 执行。安装后验证 lib 目录 755 system:system。

## 2. 旧版只读 profile.json 导致覆盖写 EACCES
日志：`rootone-20261226-113520.log.txt`
```
FileNotFoundException: /data/user/0/com.rootone.app/files/uar143204/profile.json:
open failed: EACCES (Permission denied)
```
原因：前一版本 `copyAssetTo` 把 profile 设为 0444 只读；同签名覆盖安装保留数据，
下次启动 `FileOutputStream` 覆盖写被拒。
修复：写前 `setWritable(true,false); delete()`，并且不再把 profile 设回只读。

## 3. glibc 静态二进制被 seccomp 杀掉（SIGSYS）
日志：`rootone-20261226-114242.log.txt`（只看到“失败: 143204 链路未成功”）
在 app 域直接运行安装包内 `libuar_hybrid.so --check` 复现：
```
rc=159 (128+31, SIGSYS) / Bad system call
```
原因：之前用 aarch64-linux-gnu-gcc **静态 glibc** 编译，glibc 启动阶段调用了
Android 应用 seccomp 白名单外的系统调用。
修复：改用 **musl 1.2.5 静态编译**。app 域验证 `--check` 返回 `CHECK_OK`、
`--selftest` 返回 `SELFTEST OK`。

## 4. musl accept() 走 SYS_accept=202 被 seccomp 拦截（关键）
日志：`rootone-20261226-115420.log.txt`
```
[uar] STAGEA_SUCCESS stage=4 slide=0x2087600000 P=0xffffff897403d000
[44.341] PHASE_A listeners=480
失败: 143204 链路未成功 · uar 提前退出 rc=159
```
探针（app 域 uid 10350，SIGSYS handler 打印 `si_syscall`）确认：
```
socket/bind/listen/getsockname/connect 全部成功
accept(l,0,0)        -> SIGSYS syscall=202
accept4(l,0,0,0)     -> musl 特例 flg==0 时退回 accept() -> SIGSYS syscall=202
syscall(242, accept4)-> 成功
```
Android 应用 seccomp 允许 `accept4=242`，禁止旧 `accept=202`。
修复：把 `hybrid_143466.c` 两处与 `race_61821.inc` 一处的 `accept(...)` 全部改为
`accept4(..., SOCK_CLOEXEC)`（非零 flags 使 musl 使用 `SYS_accept4=242`）。
同时用探针确认 `perf_event_open` 在 seccomp 白名单内（enforcing 时返回 EACCES 是
SELinux 限制，Stage B 翻 permissive 后成功）。

## 5. 最终成功
日志：`rootone-20261226-120539.log.txt`
- 管理器：KernelSU 官方 `me.weishu.kernelsu`
- `STAGEA_SUCCESS stage=0 slide=0x1be8600000`
- `PERF_CRED_OK`、`CRED_ALL_OK`、`WRITE TIF_SECCOMP OK`、`SECCOMP mode=2`、
  `AFTER_SECCOMP Seccomp: 0`
- `HELPER_FORKED` 指向 `libuar_helper.so`
- `KSUD_PATH=/data/app/.../me.weishu.kernelsu-.../lib/arm64/libksud.so`
- `ROOT_KEEPER=held held=1605 pids=3`
- `LATE_LOAD_LIVE t=220ms`、`MODULE_LIVE_FINAL=1`、`ENFORCE_FINAL=1`
- `RESULT=KSU_LIVE line=kernelsu ... Live`
- `KSU_HELPER_DONE`、`✓ Root 已生效`

## 备注：helper 清理 /data/local/tmp
2.5.1 helper 在 marker 不在 /data/local/tmp 时会执行 `clean_local_tmp()`，
实测 `TMP_CLEAN removed=135 kept_dalvik=1`，会删除 `/data/local/tmp` 下的临时工作区
（包括本仓库早期放在 /data/local/tmp/eta 的工作文件）；最终成果从 APK 与日志恢复整理。
