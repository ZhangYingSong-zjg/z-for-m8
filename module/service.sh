#!/system/bin/sh
# z-for-m8 合并模块：开机启动内置 KeyMint 守护、温控关闭、群控手机端代理
MODDIR=${0%/*}
FARM_DIR=/data/adb/farm

mkdir -p "$FARM_DIR/logs" "$FARM_DIR/profiles" "$FARM_DIR/archive"

# 0) libstagefright NoMount 重定向：让普通 App 读不到带 lineage 符号的原生库副本
if [ -x /data/adb/ksu/bin/ksud ]; then
    /data/adb/ksu/bin/ksud nomount hot-load z-for-m8 >/dev/null 2>&1
fi

# 0.1) 延迟禁用/停止仍在后台运行的 Lineage/Proton 隐藏包
if [ -f "$MODDIR/rom-pkgs.sh" ]; then
    if command -v setsid >/dev/null 2>&1; then
        setsid sh "$MODDIR/rom-pkgs.sh" >/dev/null 2>&1 &
    else
        sh "$MODDIR/rom-pkgs.sh" >/dev/null 2>&1 &
    fi
fi

# 1) 内置 KeyMint (oh_my_keymint) 服务：启动 keymint / injector 守护并做环境属性隐藏
OMK_SERVICE="$MODDIR/submods/omk/service.sh"
if [ -f "$OMK_SERVICE" ]; then
    if command -v setsid >/dev/null 2>&1; then
        setsid sh "$OMK_SERVICE" >/dev/null 2>&1 &
    else
        sh "$OMK_SERVICE" >/dev/null 2>&1 &
    fi
fi

# 2) 温控关闭（原 thermal-off 模块）
if [ -f "$MODDIR/thermal-off.sh" ]; then
    if command -v setsid >/dev/null 2>&1; then
        setsid sh "$MODDIR/thermal-off.sh" >/dev/null 2>&1 &
    else
        sh "$MODDIR/thermal-off.sh" >/dev/null 2>&1 &
    fi
fi

# 3) 伪装 Bootloader 锁定状态（属性层；TEE 认证链仍由内置 KeyMint 负责）
RP=/data/adb/ksu/bin/resetprop
if [ -x "$RP" ]; then
    "$RP" -n ro.boot.verifiedbootstate green 2>/dev/null
    "$RP" -n ro.boot.flash.locked 1 2>/dev/null
    "$RP" -n ro.boot.vbmeta.device_state locked 2>/dev/null
fi

# 4) 模块升级后自动同步手机端脚本，保证 spoofctl / agent 与总控协议一致
if [ -f "$MODDIR/farm/farm-agent.sh" ] && [ -f "$MODDIR/farm/spoofctl" ]; then
    cp -f "$MODDIR/farm/farm-agent.sh" "$FARM_DIR/farm-agent.sh"
    cp -f "$MODDIR/farm/spoofctl" "$FARM_DIR/spoofctl"
    [ -f "$MODDIR/farm/oaid-sync" ] && cp -f "$MODDIR/farm/oaid-sync" "$FARM_DIR/oaid-sync"
    chmod 755 "$FARM_DIR/farm-agent.sh" "$FARM_DIR/spoofctl" "$FARM_DIR/oaid-sync" 2>/dev/null
fi

# 5) OAID Provider 未安装则补装；随后把当前已配置 App 的 OAID 映射同步给它
if [ -f "$MODDIR/oaid-provider.apk" ] && command -v pm >/dev/null 2>&1; then
    pm path com.uodis.opendevice >/dev/null 2>&1 || pm install -r "$MODDIR/oaid-provider.apk" >/dev/null 2>&1
fi
[ -x "$FARM_DIR/oaid-sync" ] && "$FARM_DIR/oaid-sync"

# 6) 群控代理启动（没有配置或仍是模板占位 Token 时不启动）
[ -f "$FARM_DIR/agent.conf" ] || exit 0
if grep -q 'REPLACE_WITH_FARM_TOKEN' "$FARM_DIR/agent.conf" 2>/dev/null; then
    exit 0
fi

# 已在运行则不重复拉起（必须确认这个 PID 真的是 farm-agent，避免重启后 PID 复用误判）
if [ -f "$FARM_DIR/agent.pid" ]; then
    old_pid=$(cat "$FARM_DIR/agent.pid" 2>/dev/null)
    if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null && grep -qa 'farm-agent' "/proc/$old_pid/cmdline" 2>/dev/null; then
        exit 0
    fi
fi

cd "$FARM_DIR" || exit 0
if command -v setsid >/dev/null 2>&1; then
    setsid sh "$FARM_DIR/farm-agent.sh" >/dev/null 2>&1 &
else
    sh "$FARM_DIR/farm-agent.sh" >/dev/null 2>&1 &
fi