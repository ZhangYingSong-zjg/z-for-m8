#!/system/bin/sh
# z-for-m8 合并模块：post-fs-data
# 负责：zygote 前构建类型属性、内置 ReZygisk 环境准备、内置 KeyMint 初始化
MODDIR=${0%/*}
RP=/data/adb/ksu/bin/resetprop
if [ ! -x "$RP" ]; then
    RP="$(command -v resetprop 2>/dev/null)"
fi

# 1) zygote 启动前统一构建类型属性，避免运行时改 ro.build.type 造成 Build 字段不一致
if [ -n "$RP" ] && [ -x "$RP" ]; then
    "$RP" -n ro.build.type user 2>/dev/null
    "$RP" -n ro.debuggable 0 2>/dev/null
    "$RP" -n ro.build.tags release-keys 2>/dev/null
fi

# 2) 修正内置 ReZygisk 文件权限与 SELinux 上下文
chmod 0755 "$MODDIR/bin/"* 2>/dev/null
chmod 0644 "$MODDIR/lib64/libzygisk.so" "$MODDIR/lib/libzygisk.so" 2>/dev/null
chcon u:object_r:system_lib_file:s0 "$MODDIR/lib64/libzygisk.so" "$MODDIR/lib/libzygisk.so" 2>/dev/null
chcon u:object_r:system_file:s0 "$MODDIR/bin/"* 2>/dev/null

# 3) 内置 KeyMint (oh_my_keymint) post-fs-data：布置 keybox / injector 配置并准备状态目录
OMK="$MODDIR/submods/omk"
if [ -f "$OMK/post-fs-data.sh" ]; then
    sh "$OMK/post-fs-data.sh" >/dev/null 2>&1
fi

# 4) 启动内置 ReZygisk monitor（替代独立 Zygisk Next / ReZygisk 模块）
TMP_PATH=/data/adb/z-for-m8/run
rm -rf "$TMP_PATH"
mkdir -p "$TMP_PATH"
chmod 0555 "$TMP_PATH"
chcon u:object_r:system_file:s0 "$TMP_PATH" 2>/dev/null

# 确保子模块 .so 可读
chmod 0644 "$MODDIR/submods/hma/zygisk/"*.so "$MODDIR/submods/omk/zygisk/"*.so 2>/dev/null

cd "$MODDIR" || exit 0
if [ -x "$MODDIR/bin/zygisk-ptrace64" ]; then
    "$MODDIR/bin/zygisk-ptrace64" monitor >/dev/null 2>&1 &
fi