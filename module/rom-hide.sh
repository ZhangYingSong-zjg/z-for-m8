#!/system/bin/sh
# z-for-m8 ROM 痕迹伪装：清理全局 LineageOS 属性 + 用 OriginSU SuSFS 对普通 App 隐藏 Lineage 文件
# 只作用于 uid>=10000 的普通 App 进程，system_server / SystemUI（uid 1000）不隐藏，避免影响系统自身。
# 注意：本脚本在 post-fs-data 阶段执行，所有修改都在每次开机时自动重新应用。

RP="${1:-/data/adb/ksu/bin/resetprop}"
SUSFS="${SUSFS_BIN:-/data/adb/ksu/bin/ksu_susfs}"
LOG_DIR="/data/adb/z-for-m8/logs"
LOG="$LOG_DIR/rom-hide.log"
mkdir -p "$LOG_DIR" 2>/dev/null

log() {
    echo "$(date '+%m-%d %H:%M:%S' 2>/dev/null) $*" >> "$LOG" 2>/dev/null
}

# ── 1) 清理全局 LineageOS 属性（zygote 启动前，ro.* 才可覆盖）──
sanitize_props() {
    [ -n "$RP" ] && [ -x "$RP" ] || return 0

    dev=$(getprop ro.product.device 2>/dev/null)
    [ -z "$dev" ] && dev=dipper

    # Build.DISPLAY 改成当前 AOSP build id，保持 Build.DISPLAY 和 Build.ID 一致，不再是 LineageOS (lineage_dipper-userdebug...)
    bid=$(getprop ro.build.id 2>/dev/null)
    if [ -n "$bid" ]; then
        "$RP" -n ro.build.display.id "$bid" 2>/dev/null
    fi

    # ro.build.flavor：lineage_dipper-userdebug -> dipper-user
    fl=$(getprop ro.build.flavor 2>/dev/null)
    case "$fl" in
        *lineage*|*userdebug*|*eng*)
            "$RP" -n ro.build.flavor "${dev}-user" 2>/dev/null
            ;;
    esac

    # 各分区产品名：lineage_dipper -> dipper
    for p in ro.product.name ro.product.system.name ro.product.system_ext.name \
             ro.product.product.name ro.product.vendor.name ro.product.vendor_dlkm.name \
             ro.product.odm.name ro.product.odm_dlkm.name ro.product.bootimage.name; do
        v=$(getprop "$p" 2>/dev/null)
        case "$v" in
            *lineage*) "$RP" -n "$p" "$dev" 2>/dev/null ;;
        esac
    done

    # ro.build.description 若带 lineage/userdebug 标记，改成普通 user 描述
    desc=$(getprop ro.build.description 2>/dev/null)
    case "$desc" in
        *lineage*|*userdebug*|*dev-keys*|*test-keys*)
            nd=$(printf '%s' "$desc" | sed "s/lineage_[A-Za-z0-9_]*/$dev/g; s/userdebug/user/g; s/dev-keys/release-keys/g; s/test-keys/release-keys/g")
            [ -n "$nd" ] && "$RP" -n ro.build.description "$nd" 2>/dev/null
            ;;
    esac

    # 相机辅助包列表里去掉 lineageos 相机
    cam=$(getprop vendor.camera.aux.packagelist 2>/dev/null)
    case "$cam" in
        *lineage*)
            ncam=$(printf '%s' "$cam" | tr ',' '\n' | grep -vi lineage | tr '\n' ',' | sed 's/,$//')
            [ -n "$ncam" ] && "$RP" -n vendor.camera.aux.packagelist "$ncam" 2>/dev/null
            ;;
    esac

    # 删除所有 ro.lineage* / ro.modversion* 属性（动态扫描，换 ROM 版本也适用）
    props=$(getprop 2>/dev/null | sed -n 's/^\[\([^]]*\)\]:.*/\1/p' | grep -E '^ro\.(lineage|modversion)')
    for p in $props; do
        "$RP" -d "$p" 2>/dev/null
    done

    # 明确兜底删除关键属性（防止 getprop 输出格式/大小写差异漏掉）
    for p in ro.lineage.build.version ro.lineage.device ro.lineage.display.version \
             ro.lineage.releasetype ro.lineage.version ro.lineagelegal.url ro.modversion; do
        "$RP" -d "$p" 2>/dev/null
    done
}

# 这些路径是 zygote 进程已经打开的 fd 的来源（platform-res + overlay + resource-cache idmap）。
# 若用 SuSFS 全局隐藏，AppZygote fork 后按路径重开 fd 会失败并崩溃（Duck 会报 SELinux paradox）；
# 所以不交给 SuSFS，改由 z-for-m8 的 Zygisk 原生 hook 只在普通 App 进程内隐藏。
is_zygote_open_path() {
    case "$1" in
        /system/framework/org.lineageos.platform-res.apk|\
        /vendor/overlay/framework-res__lineage_dipper__auto_generated_rro_vendor.apk|\
        /product/overlay/framework-res__lineage_dipper__auto_generated_rro_product.apk|\
        /vendor/overlay/org.lineageos.platform-res__lineage_dipper__auto_generated_rro_vendor.apk|\
        /data/resource-cache/vendor@overlay@framework-res__lineage_dipper__auto_generated_rro_vendor.apk@idmap|\
        /data/resource-cache/product@overlay@framework-res__lineage_dipper__auto_generated_rro_product.apk@idmap|\
        /data/resource-cache/vendor@overlay@org.lineageos.platform-res__lineage_dipper__auto_generated_rro_vendor.apk@idmap)
            return 0 ;;
    esac
    return 1
}

# 清掉旧版本脚本写入 .susfs.json 的上述路径，避免下次开机仍被内核加载
susfs_unpersist_zygote_paths() {
    [ -n "$SUSFS" ] && [ -x "$SUSFS" ] || return 0
    for oldp in \
        /system/framework/org.lineageos.platform-res.apk \
        /vendor/overlay/framework-res__lineage_dipper__auto_generated_rro_vendor.apk \
        /product/overlay/framework-res__lineage_dipper__auto_generated_rro_product.apk \
        /vendor/overlay/org.lineageos.platform-res__lineage_dipper__auto_generated_rro_vendor.apk \
        "/data/resource-cache/vendor@overlay@framework-res__lineage_dipper__auto_generated_rro_vendor.apk@idmap" \
        "/data/resource-cache/product@overlay@framework-res__lineage_dipper__auto_generated_rro_product.apk@idmap" \
        "/data/resource-cache/vendor@overlay@org.lineageos.platform-res__lineage_dipper__auto_generated_rro_vendor.apk@idmap"; do
        "$SUSFS" config sus_path remove "$oldp" >/dev/null 2>&1
    done
    log "unpersist zygote-open paths done"
}

# ── 2) SuSFS 隐藏 Lineage 文件（只对 ordinary app 进程生效）──
susfs_hide() {
    p="$1"
    [ -n "$p" ] || return 0
    if is_zygote_open_path "$p"; then
        return 0
    fi
    [ -e "$p" ] || return 0
    [ -n "$SUSFS" ] && [ -x "$SUSFS" ] || return 0

    # 持久化到 OriginSU .susfs.json，下次开机由 SusFS 自动加载；--loop 让新建 App 进程也重新打标
    if ! "$SUSFS" config sus_path list 2>/dev/null | grep -qF "\"path\": \"$p\""; then
        "$SUSFS" config sus_path add --loop "$p" >/dev/null 2>&1
        log "persist sus_path $p"
    fi
    # 当前这次开机立即生效
    "$SUSFS" add_sus_path_loop "$p" >/dev/null 2>&1
}

hide_paths() {
    [ -n "$SUSFS" ] && [ -x "$SUSFS" ] || return 0

    # 2.1 框架文件与 SELinux 策略文本（Duck Custom ROM 的直接证据）
    for p in \
        /system/framework/org.lineageos.platform-res.apk \
        /system/framework/org.lineageos.platform.jar \
        /system/framework/oat/arm64/org.lineageos.platform.vdex \
        /system/framework/oat/arm64/org.lineageos.platform.odex \
        /system/framework/oat/arm/org.lineageos.platform.vdex \
        /system/framework/oat/arm/org.lineageos.platform.odex \
        /vendor/etc/selinux/vendor_sepolicy.cil \
        /vendor/etc/selinux/vendor_file_contexts \
        /system_ext/etc/selinux/system_ext_sepolicy.cil \
        /vendor/lib64/vendor.lineage.health-V2-ndk.so \
        /vendor/lib64/vendor.lineage.livedisplay-V1-ndk.so \
        /vendor/lib/vendor.lineage.health-V2-ndk.so \
        /vendor/lib/vendor.lineage.livedisplay-V1-ndk.so; do
        susfs_hide "$p"
    done

    # 2.2 动态扫描：overlay、框架、权限/系统配置里文件名带 lineage 的文件或目录
    for d in \
        /product/overlay \
        /vendor/overlay \
        /system/framework \
        /system/etc/permissions /system_ext/etc/permissions /product/etc/permissions /vendor/etc/permissions \
        /system/etc/sysconfig /system_ext/etc/sysconfig /product/etc/sysconfig \
        /system_ext/etc/default-permissions /product/etc/default-permissions; do
        [ -d "$d" ] || continue
        for p in $(find "$d" -maxdepth 2 -iname '*lineage*' 2>/dev/null); do
            susfs_hide "$p"
        done
    done
}

ensure_hma_config() {
    init_cfg="/data/adb/modules/z-for-m8/rom-hide/hma-config.json"
    [ -f "$init_cfg" ] || return 0

    hdir=""
    for d in /data/misc/hide_my_applist*; do
        [ -d "$d" ] && hdir="$d" && break
    done
    if [ -z "$hdir" ]; then
        hdir="/data/misc/hide_my_applist_zform8"
        mkdir -p "$hdir" 2>/dev/null
    fi
    [ -n "$hdir" ] || return 0

    if [ ! -f "$hdir/config.json" ] || ! cmp -s "$init_cfg" "$hdir/config.json"; then
        cp -f "$init_cfg" "$hdir/config.json" 2>/dev/null || return 0
        chown system:system "$hdir" "$hdir/config.json" 2>/dev/null
        chmod 700 "$hdir" 2>/dev/null
        chmod 600 "$hdir/config.json" 2>/dev/null
        chcon u:object_r:system_data_file:s0 "$hdir" "$hdir/config.json" 2>/dev/null
        log "seeded HMA config $hdir/config.json"
    fi
}

sanitize_props
susfs_unpersist_zygote_paths
hide_paths
ensure_hma_config
log "rom-hide done"
exit 0