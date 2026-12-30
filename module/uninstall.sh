#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2025-2026 Seyud
# Device Faker: https://github.com/Seyud/device_faker

# 停止群控手机端代理
if [ -f /data/adb/farm/agent.pid ]; then
    kill "$(cat /data/adb/farm/agent.pid 2>/dev/null)" 2>/dev/null
    rm -f /data/adb/farm/agent.pid
fi

# 清理内置 KeyMint 的持久状态
MODDIR=${0%/*}
if [ -f "$MODDIR/submods/omk/uninstall.sh" ]; then
    KSU=true sh "$MODDIR/submods/omk/uninstall.sh" >/dev/null 2>&1 || true
fi

# 卸载 OAID Provider（普通数据区 App）
if command -v pm >/dev/null 2>&1; then
    pm uninstall com.uodis.opendevice >/dev/null 2>&1 || true
    pm uninstall com.mdid.msa >/dev/null 2>&1 || true
fi

rm -rf /data/adb/z-for-m8