#!/system/bin/sh
# z-for-m8：等系统启动完成后，禁用仍在后台运行的 Lineage/Proton 隐藏包，
# 避免 App 侧检测到「包被 HMA 隐藏了但对应 UID 还在运行」的 UID 不一致警告。
LOG_DIR="/data/adb/z-for-m8/logs"
LOG="$LOG_DIR/rom-hide.log"
mkdir -p "$LOG_DIR" 2>/dev/null

log() {
    echo "$(date '+%m-%d %H:%M:%S' 2>/dev/null) $*" >> "$LOG" 2>/dev/null
}

i=0
while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$i" -lt 60 ]; do
    sleep 2
    i=$((i + 1))
done

for pkg in \
    org.lineageos.twelve \
    org.lineageos.pocketmode \
    org.lineageos.audiofx \
    org.protonaosp.deviceconfig \
    org.lineageos.updater \
    org.lineageos.settingsconfig; do
    pm disable-user --user 0 "$pkg" >/dev/null 2>&1
    am force-stop "$pkg" >/dev/null 2>&1
    log "disable+stop $pkg"
done

# 有些包会在收到开机完成广播后再拉起一次，稍等再清一遍
sleep 8
for pkg in \
    org.lineageos.twelve \
    org.lineageos.pocketmode \
    org.lineageos.audiofx \
    org.protonaosp.deviceconfig \
    org.lineageos.updater \
    org.lineageos.settingsconfig; do
    am force-stop "$pkg" >/dev/null 2>&1
done
log "rom-pkgs done"
exit 0