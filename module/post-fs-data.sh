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

# 1.1) ROM 痕迹伪装：清掉全局 LineageOS 属性，并让 SuSFS 对普通 App 隐藏 Lineage 文件
#      （只隐藏 uid>=10000 的 App 进程；system_server/SystemUI 不受影响）
if [ -f "$MODDIR/rom-hide.sh" ]; then
    sh "$MODDIR/rom-hide.sh" "$RP" >/dev/null 2>&1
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
# 将运行目录与 libzygisk.so 放到 /data/local 下的普通目录，避免给 zygote 授予 /data/adb 遍历权限而被 DirtySepolicy 检测
MNT_DIR=/data/local/z-for-m8
rm -rf "$MNT_DIR"
mkdir -p "$MNT_DIR/lib64" "$MNT_DIR/lib" "$MNT_DIR/run"
if [ -f "$MODDIR/lib64/libzygisk.so" ]; then
    cp "$MODDIR/lib64/libzygisk.so" "$MNT_DIR/lib64/libzygisk.so"
fi
if [ -f "$MODDIR/lib/libzygisk.so" ]; then
    cp "$MODDIR/lib/libzygisk.so" "$MNT_DIR/lib/libzygisk.so"
fi
chmod 0755 "$MNT_DIR" "$MNT_DIR/lib64" "$MNT_DIR/lib"
chmod 0644 "$MNT_DIR/lib64/libzygisk.so" "$MNT_DIR/lib/libzygisk.so" 2>/dev/null
chmod 0555 "$MNT_DIR/run"
chcon u:object_r:system_file:s0 "$MNT_DIR" "$MNT_DIR/lib64" "$MNT_DIR/lib" "$MNT_DIR/run" 2>/dev/null
chcon u:object_r:system_lib_file:s0 "$MNT_DIR/lib64/libzygisk.so" "$MNT_DIR/lib/libzygisk.so" 2>/dev/null

# 确保子模块 .so 可读
chmod 0644 "$MODDIR/submods/hma/zygisk/"*.so "$MODDIR/submods/hma/lib/arm64-v8a/"*.so "$MODDIR/submods/omk/zygisk/"*.so 2>/dev/null

# 4.1) 把启用模块镜像到 zygote 可读目录：zygote 的 SELinux 域无权穿越 /data/adb，
#      直接按 /data/adb/modules/... 路径加载会让所有 Zygisk 模块(含 HMA)静默加载失败
MODS_DST="$MNT_DIR/mods"
mkdir -p "$MODS_DST"
for m in /data/adb/modules/*; do
    [ -d "$m" ] || continue
    [ -f "$m/disable" ] && continue
    [ -f "$m/remove" ] && continue
    name="${m##*/}"
    cp -r "$m" "$MODS_DST/$name" 2>/dev/null
done
chmod -R u=rwX,go=rX "$MODS_DST" 2>/dev/null
chcon -R u:object_r:system_file:s0 "$MODS_DST" 2>/dev/null
find "$MODS_DST" -type f -name '*.so' -exec chcon u:object_r:system_lib_file:s0 {} + 2>/dev/null

cd "$MODDIR" || exit 0
if [ -x "$MODDIR/bin/zygisk-ptrace64" ]; then
    "$MODDIR/bin/zygisk-ptrace64" monitor >/dev/null 2>&1 &
fi