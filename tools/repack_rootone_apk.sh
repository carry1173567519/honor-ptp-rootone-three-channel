#!/bin/sh
# Repack Root One 4-channel APK from base APK + compiled classes.dex + assets + native libs.
# Usage:
#   CLASSES_DEX=path/to/classes.dex KS=path/to/key.jks KS_PASS=pass KEY_PASS=pass \
#     sh tools/repack_rootone_apk.sh [output.apk]
# The decompiled Java source is in src/rootone_decompiled/sources for reference;
# AndroidManifest extractNativeLibs defaults to true (verified on device).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BASE=${BASE:-$ROOT/artifacts/apks/Root_One_1.7.apk}
DEX=${CLASSES_DEX:?set CLASSES_DEX to compiled classes.dex}
OUT=${1:-$ROOT/build/Root_One_1.7_4ch.apk}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
python3 - "$BASE" "$DEX" "$ROOT" "$WORK/unsigned.apk" <<'PY'
import sys, zipfile, os
base, dex, root, out = sys.argv[1:5]
assets = os.path.join(root, 'artifacts', 'assets')
libs = {
 'lib/arm64-v8a/libuar_hybrid.so': open(os.path.join(root,'artifacts','binaries','uar-hybrid-musl'),'rb').read(),
 'lib/arm64-v8a/libuar_helper.so': open(os.path.join(root,'artifacts','binaries','uar-helper-musl'),'rb').read(),
}
asset_list = {
 'uar143204-profile.json': os.path.join(assets,'profile-6.6.139-g160d27909d27.json'),
 'run97935.sh': os.path.join(assets,'run97935.sh'),
 'cve97935-kopatch': os.path.join(assets,'cve97935-kopatch'),
 'cve97935-syms.txt': os.path.join(assets,'cve97935-syms.txt'),
 'cve97935-meta': os.path.join(assets,'cve97935-meta'),
 'hb-patchko': os.path.join(assets,'hb-patchko'),
 'cve53361-ko_patch': os.path.join(assets,'cve53361-ko_patch'),
 'cve97935': os.path.join(root,'artifacts','binaries','cve97935-v2.0.158-multimgr'),
 'cve99491': os.path.join(root,'artifacts','binaries','cve99491-musl'),
 'ksud99491-patched': os.path.join(root,'artifacts','binaries','ksud99491-patched'),
 'ks-99491-6.6.ko': os.path.join(root,'artifacts','binaries','ks-99491-6.6.ko'),
 'run99491.sh': os.path.join(assets,'run99491.sh'),
}
# Base APK already contains cve99490 assets and kernel-*.ko / ko_patch.
zin=zipfile.ZipFile(base); zout=zipfile.ZipFile(out,'w')
for item in zin.infolist():
    data=zin.read(item.filename)
    if item.filename=='classes.dex':
        zi=zipfile.ZipInfo(item.filename, date_time=item.date_time); zi.compress_type=zipfile.ZIP_STORED; zi.external_attr=item.external_attr
        zout.writestr(zi, open(dex,'rb').read()); continue
    if item.filename=='classes2.dex': continue
    zi=zipfile.ZipInfo(item.filename, date_time=item.date_time); zi.compress_type=item.compress_type; zi.external_attr=item.external_attr
    zout.writestr(zi, data)
for name,path in asset_list.items():
    zi=zipfile.ZipInfo('assets/'+name); zi.compress_type=zipfile.ZIP_DEFLATED; zi.external_attr=(0o100755<<16)
    zout.writestr(zi, open(path,'rb').read())
for name,data in libs.items():
    zi=zipfile.ZipInfo(name); zi.compress_type=zipfile.ZIP_DEFLATED; zi.external_attr=(0o100755<<16)
    zout.writestr(zi, data)
zout.close()
PY
zipalign -f -p 4 "$WORK/unsigned.apk" "$WORK/aligned.apk"
apksigner sign --ks "${KS:?set KS keystore}" --ks-pass "pass:${KS_PASS:?}" --key-pass "pass:${KEY_PASS:?}" --out "$OUT" "$WORK/aligned.apk"
apksigner verify --print-certs "$OUT" | head -4
