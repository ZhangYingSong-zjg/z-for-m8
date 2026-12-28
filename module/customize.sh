#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2025-2026 Seyud
# Device Faker: https://github.com/Seyud/device_faker

# Language detection: Chinese if the system locale starts with "zh", otherwise English.
LOCALE_VALUE=""
for _locale_prop in persist.sys.locale ro.product.locale persist.sys.language ro.product.locale.language; do
    _locale_val=$(getprop "$_locale_prop" 2>/dev/null)
    if [ -n "$_locale_val" ]; then
        LOCALE_VALUE="$_locale_val"
        break
    fi
done

case "$LOCALE_VALUE" in
    zh*) LANG_CN=true ;;
    *)   LANG_CN=false ;;
esac

tr_print() {
    if $LANG_CN; then
        ui_print "$1"
    else
        ui_print "$2"
    fi
}

BASE_DIR="/data/adb/z-for-m8"
CONFIG_DIR="$BASE_DIR/config"
ARCHIVE_DIR="$BASE_DIR/archive"
LOG_DIR="$BASE_DIR/logs"
CONFIG_FILE="$CONFIG_DIR/config.toml"

chooseport() {
    local timeout=10
    local count=0
    while [ $count -lt $timeout ]; do
        local key_event=$(timeout 1 getevent -lc 1 2>&1 | grep VOLUME | grep " DOWN")
        if [ -n "$key_event" ]; then
            echo "$key_event" | grep VOLUMEUP > /dev/null && return 0 || return 1
        fi
        count=$((count + 1))
    done
    return 1
}

tr_print "- 安装 z-for-m8 模块" "- Installing z-for-m8 module"
mkdir -p "$CONFIG_DIR" "$ARCHIVE_DIR" "$LOG_DIR"
chmod 755 "$BASE_DIR" "$CONFIG_DIR" "$ARCHIVE_DIR" "$LOG_DIR"

SHOULD_COPY_CONFIG=true

if [ -f "$CONFIG_FILE" ]; then
    tr_print "- 检测到已有配置文件" "- Existing config file detected"
    tr_print "- 请选择配置文件处理方式：" "- Choose how to handle config:"
    tr_print "  [音量+] 使用模块默认配置（备份原有配置）" "  [Vol+] Use default config (backup existing)"
    tr_print "  [音量-] 使用现有配置" "  [Vol-] Keep existing config"
    tr_print "- 10秒内未选择将保留现有配置" "- Existing config will be kept if no choice within 10s"

    if chooseport; then
        tr_print "- 已选择：使用模块默认配置" "- Selected: use default config"
        BACKUP_FILE="$CONFIG_DIR/$(date +%Y%m%d_%H%M%S)_config.toml.bak"
        tr_print "- 备份旧配置到: $BACKUP_FILE" "- Backup saved to: $BACKUP_FILE"
        cp -f "$CONFIG_FILE" "$BACKUP_FILE"
        chmod 644 "$CONFIG_FILE" "$BACKUP_FILE"
    else
        tr_print "- 已选择：使用现有配置" "- Selected: keep existing config"
        SHOULD_COPY_CONFIG=false
    fi
fi

if [ "$SHOULD_COPY_CONFIG" = true ]; then
    cp -f "$MODPATH/config.toml" "$CONFIG_FILE"
    chmod 644 "$CONFIG_FILE"
fi



# ── 群控手机端代理（合并进本模块，安装时一并部署）──
FARM_DIR="/data/adb/farm"
mkdir -p "$FARM_DIR/logs" "$FARM_DIR/profiles" "$FARM_DIR/archive"
chmod 755 "$FARM_DIR" "$FARM_DIR/logs" "$FARM_DIR/profiles" "$FARM_DIR/archive"
if [ -f "$MODPATH/farm/farm-agent.sh" ] && [ -f "$MODPATH/farm/spoofctl" ]; then
    cp -f "$MODPATH/farm/farm-agent.sh" "$FARM_DIR/farm-agent.sh"
    cp -f "$MODPATH/farm/spoofctl" "$FARM_DIR/spoofctl"
    [ -f "$MODPATH/farm/oaid-sync" ] && cp -f "$MODPATH/farm/oaid-sync" "$FARM_DIR/oaid-sync"
    [ -f "$MODPATH/farm/submodulectl" ] && cp -f "$MODPATH/farm/submodulectl" "$FARM_DIR/submodulectl"
    [ -f "$MODPATH/farm/omk-autoadd.sh" ] && cp -f "$MODPATH/farm/omk-autoadd.sh" "$FARM_DIR/omk-autoadd.sh"
    chmod 755 "$FARM_DIR/farm-agent.sh" "$FARM_DIR/spoofctl" "$FARM_DIR/oaid-sync" "$FARM_DIR/submodulectl" "$FARM_DIR/omk-autoadd.sh" 2>/dev/null
    tr_print "- 群控代理已部署到: $FARM_DIR" "- Farm agent deployed to: $FARM_DIR"
fi
# 子模块开关：首次安装写入默认值，已有配置不覆盖
if [ -f "$MODPATH/submodules.default.conf" ] && [ ! -f "$CONFIG_DIR/submodules.conf" ]; then
    cp -f "$MODPATH/submodules.default.conf" "$CONFIG_DIR/submodules.conf"
    chmod 600 "$CONFIG_DIR/submodules.conf"
fi
# OAID Provider：普通数据区 App，不改系统分区；安装失败时由 service.sh 开机重试
if [ -f "$MODPATH/oaid-provider.apk" ] && command -v pm >/dev/null 2>&1; then
    pm install -r "$MODPATH/oaid-provider.apk" >/dev/null 2>&1 || true
fi
if [ ! -f "$FARM_DIR/agent.conf" ] && [ -f "$MODPATH/farm/agent.conf.example" ]; then
    cp -f "$MODPATH/farm/agent.conf.example" "$FARM_DIR/agent.conf"
    chmod 600 "$FARM_DIR/agent.conf"
    tr_print "- 已生成群控配置模板: $FARM_DIR/agent.conf（请填写总控地址和 Token）" "- Farm config template created: $FARM_DIR/agent.conf (fill server URL and token)"
fi

rm -f "$MODPATH/config.toml"

tr_print "- 配置文件位置: $CONFIG_FILE" "- Config file location: $CONFIG_FILE"
tr_print "- 存档目录: $ARCHIVE_DIR" "- Archive directory: $ARCHIVE_DIR"
tr_print "- 编辑配置文件添加需要伪装的应用" "- Edit config file to add apps for spoofing"
tr_print "- 修改配置后无需重启，仅需重启对应应用" "- No reboot needed, just restart the target app"

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm_recursive "$MODPATH/zygisk" 0 0 0755 0644
if [ -d "$MODPATH/bin" ]; then
    set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
fi
if [ -d "$MODPATH/lib" ]; then
    set_perm_recursive "$MODPATH/lib" 0 0 0755 0644
    set_perm "$MODPATH/lib/libzygisk.so" 0 0 0644 u:object_r:system_lib_file:s0
fi
if [ -d "$MODPATH/lib64" ]; then
    set_perm_recursive "$MODPATH/lib64" 0 0 0755 0644
    set_perm "$MODPATH/lib64/libzygisk.so" 0 0 0644 u:object_r:system_lib_file:s0
fi
if [ -f "$MODPATH/submods/omk/libs/arm64-v8a/inject" ]; then
    chmod 0755 "$MODPATH/submods/omk/libs/arm64-v8a/inject" "$MODPATH/submods/omk/libs/arm64-v8a/keymint" 2>/dev/null
    chmod 0755 "$MODPATH/submods/omk/daemon" "$MODPATH/submods/omk/daemon-injector" 2>/dev/null
fi
# 安装/更新 HMA-OSS-UID 管理器（配置仍保存在 /data/misc/hide_my_applist_*，换签名不会丢配置）
# UID 版管理器与官方版签名不同，直接覆盖安装会失败，需先卸载旧版再装新版
if [ -f "$MODPATH/submods/hma/manager.apk" ] && command -v pm >/dev/null 2>&1; then
    if ! pm install -r "$MODPATH/submods/hma/manager.apk" >/dev/null 2>&1; then
        pm uninstall org.frknkrc44.hma_oss >/dev/null 2>&1 || true
        pm install "$MODPATH/submods/hma/manager.apk" >/dev/null 2>&1 || true
    fi
fi
# 确保 HMA 子模块的伴随 so 权限正确（UID 版含 FuseHide 原生库）
if [ -d "$MODPATH/submods/hma/lib" ]; then
    set_perm_recursive "$MODPATH/submods/hma/lib" 0 0 0755 0644
    find "$MODPATH/submods/hma/lib" -type f -name '*.so' -exec chcon u:object_r:system_lib_file:s0 {} + 2>/dev/null
fi
# 原 device_faker_cli 已不随模块打包（WebUI 转换已纯前端实现）。

tr_print "- 安装完成！" "- Installation complete!"
tr_print "- 重启设备后生效" "- Reboot device to take effect"
