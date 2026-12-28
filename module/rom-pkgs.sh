#!/system/bin/sh
# z-for-m8：等系统启动完成后，处理仍在后台运行的 Lineage/Proton 包，
# 避免 App 侧检测到「包被 HMA 隐藏了但对应 UID 还在运行」的 UID 不一致警告。
# pocketmode / audiofx 两个包虽然禁用但仍会被拉起，直接对 user 0 卸载（可恢复）；
# 其余隐藏包保持禁用 + 强制停止。
LOG_DIR="/data/adb/z-for-m8/logs"
LOG="$LOG_DIR/rom-hide.log"
mkdir -p "$LOG_DIR" 2>/dev/null

FLAGS="/data/adb/z-for-m8/config/submodules.conf"
[ -f "$FLAGS" ] && . "$FLAGS"

log() {
    echo "$(date '+%m-%d %H:%M:%S' 2>/dev/null) $*" >> "$LOG" 2>/dev/null
}

if [ "${ROM_PKGS:-1}" != "1" ]; then
    log "ROM_PKGS=0 skip rom-pkgs"
    exit 0
fi

i=0
while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$i" -lt 60 ]; do
    sleep 2
    i=$((i + 1))
done

# 对 user 0 卸载：只影响当前用户，系统分区里的 APK 不动，可 install-existing 恢复
# pm uninstall 不会立刻杀正在运行的进程，再补一轮 root kill 防止残留 UID 被检测
kill_pkg_procs() {
    for pid in $(pidof "$1" 2>/dev/null); do
        kill -9 "$pid" >/dev/null 2>&1
    done
}

for pkg in \
    org.lineageos.pocketmode \
    org.lineageos.audiofx; do
    pm uninstall --user 0 "$pkg" >/dev/null 2>&1
    am force-stop --user 0 "$pkg" >/dev/null 2>&1
    kill_pkg_procs "$pkg"
    log "uninstall user0+kill $pkg"
done

for pkg in \
    org.lineageos.twelve \
    org.lineageos.pocketmode \
    org.lineageos.audiofx \
    org.protonaosp.deviceconfig \
    org.lineageos.updater \
    org.lineageos.settingsconfig; do
    pm disable-user --user 0 "$pkg" >/dev/null 2>&1
    am force-stop --user 0 "$pkg" >/dev/null 2>&1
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
    am force-stop --user 0 "$pkg" >/dev/null 2>&1
    kill_pkg_procs "$pkg"
done
log "rom-pkgs done"
exit 0