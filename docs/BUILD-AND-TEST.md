# 构建与测试记录

## 环境
- 构建 chroot：Debian aarch64（Eta Linux 环境），gcc 14.2 (`aarch64-linux-gnu-gcc`)，musl 1.2.5（apt `musl-tools`），
  OpenJDK 25（`javac --release 8`），Android `d8.jar`、`android.jar`（API 36）、`zipalign`、`apksigner`。
- 目标设备：HONOR PTP-AN00，Android 17，`6.6.139-android15-8-g160d27909d27-abogki586174352-4k`，4K 页。

## 1. 构建 143204 musl 静态二进制
```sh
cd src/cve143204
musl-gcc -O2 -std=gnu11 -I src -idirafter /usr/include -idirafter /usr/include/aarch64-linux-gnu \
  src/uar_61821.c src/hybrid_143466.c src/profile.c -o uar-hybrid -pthread -static
musl-gcc -O2 -Wall -Wextra -o helper src/umh_ksu_helper.c -static
```
产物放入 APK：`lib/arm64-v8a/libuar_hybrid.so`、`lib/arm64-v8a/libuar_helper.so`。

## 2. 构建 97935 多管理器引擎（if needed）
```sh
cd src/cve97935
aarch64-linux-gnu-gcc -O2 -std=gnu11 -fPIE -fno-stack-protector -pthread \
  -Dmain=dynload_entry -I src src/dynload.c -c -o /tmp/dynload.o
aarch64-linux-gnu-gcc -O2 -std=gnu11 -fPIE -fno-stack-protector -pthread \
  -I src src/cve97935.c /tmp/dynload.o -static-pie -o cve97935
```
成品位于 `artifacts/binaries/cve97935-v2.0.158-multimgr`（938,016 B）。

## 3. 重新打包 Root One APK
本仓库不包含签名 keystore。构建步骤：
1. `javac --release 8 -cp android.jar -d classes $(find src/rootone_decompiled/sources -name '*.java')`
   （实际开发使用原始 jadx 还原工程；见 `tools/build_rootone_apk.sh` 注释）
2. `d8 --release --min-api 26 --lib android.jar --output dex classes/...`
3. 以原版 `Root_One_1.7.apk` 为底：
   - 替换 `classes.dex`，移除 `classes2.dex`；
   - 写入 `assets/*`（cve99490/cve97935 资产、uar143204-profile.json 等）；
   - 写入 `lib/arm64-v8a/libuar_hybrid.so`、`lib/arm64-v8a/libuar_helper.so`；
4. `zipalign -f -p 4 unsigned.apk aligned.apk`
5. `apksigner sign --ks <your.jks> --out Root_One_1.7_3ch_fixed.apk aligned.apk`
注意：AndroidManifest 无需显式写 extractNativeLibs，默认 true；安装后
`dumpsys package` 应显示 `extractNativeLibs=true` 且 `primaryCpuAbi=arm64-v8a`。

## 4. 校验
- 安装后从 app 域（uid 10350 / untrusted_app，Seccomp=2）执行安装目录里的
  `libuar_hybrid.so --profile <profile> --check` → 必须 `CHECK_OK`，不能出现 `Bad system call`。
- `--selftest` → `SELFTEST OK`（98304 workers）。
- 143204 全链：整机重启到干净启动（无 kernelsu/su）→ 打开 Root One →
  选 143204 + KernelSU 官方 → 保持前台 5–10 秒。
  成功日志应包含 `STAGEA_SUCCESS`、`PERF_CRED_OK`、`WRITE TIF_SECCOMP OK`、
  `HELPER_FORKED`、`KSUD_PATH=.../me.weishu.kernelsu-.../libksud.so`、
  `LATE_LOAD_LIVE`、`ROOT_KEEPER=held`、`MODULE_LIVE_FINAL=1`、`RESULT=KSU_LIVE`、
  `KSU_HELPER_DONE`。

## 5. 实测结果
- 2026-12-26 12:05:39，干净启动 + KernelSU 官方，全链成功，日志
  `logs/rootone/rootone-20261226-120539.log.txt`。
- 成功时 `ROOT_KEEPER=held held=1605 pids=3 errors=0 scan_errors=0`，
  `KSUD_VERSION_OUT=ksud 3.3.2-10-ga142d896 (uapi: 7)`，
  `LATE_LOAD_LIVE t=220ms`，`ENFORCE_FINAL=1`。
