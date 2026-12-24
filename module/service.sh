#!/system/bin/sh
# z-for-m8 合并模块：开机同步并拉起群控手机端代理（farm-agent）
MODDIR=${0%/*}
FARM_DIR=/data/adb/farm

mkdir -p "$FARM_DIR/logs" "$FARM_DIR/profiles" "$FARM_DIR/archive"

# 模块升级后自动同步手机端脚本，保证 spoofctl / agent 与总控协议一致
if [ -f "$MODDIR/farm/farm-agent.sh" ] && [ -f "$MODDIR/farm/spoofctl" ]; then
    cp -f "$MODDIR/farm/farm-agent.sh" "$FARM_DIR/farm-agent.sh"
    cp -f "$MODDIR/farm/spoofctl" "$FARM_DIR/spoofctl"
    [ -f "$MODDIR/farm/oaid-sync" ] && cp -f "$MODDIR/farm/oaid-sync" "$FARM_DIR/oaid-sync"
    chmod 755 "$FARM_DIR/farm-agent.sh" "$FARM_DIR/spoofctl" "$FARM_DIR/oaid-sync" 2>/dev/null
fi

# OAID Provider 未安装则补装；随后把当前已配置 App 的 OAID 映射同步给它
if [ -f "$MODDIR/oaid-provider.apk" ] && command -v pm >/dev/null 2>&1; then
    pm path com.uodis.opendevice >/dev/null 2>&1 || pm install -r "$MODDIR/oaid-provider.apk" >/dev/null 2>&1
fi
[ -x "$FARM_DIR/oaid-sync" ] && "$FARM_DIR/oaid-sync"

# 没有配置或仍是模板占位 Token 时不启动
[ -f "$FARM_DIR/agent.conf" ] || exit 0
if grep -q 'REPLACE_WITH_FARM_TOKEN' "$FARM_DIR/agent.conf" 2>/dev/null; then
    exit 0
fi

# 已在运行则不重复拉起
if [ -f "$FARM_DIR/agent.pid" ]; then
    old_pid=$(cat "$FARM_DIR/agent.pid" 2>/dev/null)
    if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
        exit 0
    fi
fi

cd "$FARM_DIR" || exit 0
if command -v setsid >/dev/null 2>&1; then
    setsid sh "$FARM_DIR/farm-agent.sh" >/dev/null 2>&1 &
else
    sh "$FARM_DIR/farm-agent.sh" >/dev/null 2>&1 &
fi
