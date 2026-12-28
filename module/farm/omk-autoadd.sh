#!/system/bin/sh
# z-for-m8: OMK scoop 自动收录新安装的第三方 App
# 常驻进程：跟随模块 service.sh 启动；开关 OMK_AUTO_ADD 位于 /data/adb/z-for-m8/config/submodules.conf
# 规则：
#   - 开关打开且首次启动：把当前已装第三方 App 记为基线，不批量加入 scoop
#   - 之后新装的第三方 App 自动追加到 OMK injector.toml 的 scoop，并触发 OMK 重新注入
#   - 手动从 scoop 删除但 App 还在的，不会反复加回；App 卸载后再装回来会重新自动加入

export PATH="/system/bin:/system/xbin:/vendor/bin:$PATH"

BASE_DIR="/data/adb/z-for-m8"
CFG_DIR="$BASE_DIR/config"
LOG_DIR="$BASE_DIR/logs"
FLAGS="$CFG_DIR/submodules.conf"
SEEN="$CFG_DIR/omk-autoadd.seen"
CUR="$CFG_DIR/omk-autoadd.cur"
LOCK_DIR="$CFG_DIR/omk-autoadd.lock"
PID_FILE="$CFG_DIR/omk-autoadd.pid"
OMK_DIR="/data/misc/keystore/omk"
OMK_STATE="/data/adb/omk"
INJECTOR="$OMK_DIR/injector.toml"
LOG="$LOG_DIR/omk-autoadd.log"

mkdir -p "$CFG_DIR" "$LOG_DIR" "$OMK_STATE" 2>/dev/null

log() {
    echo "$(date '+%m-%d %H:%M:%S' 2>/dev/null) $*" >> "$LOG" 2>/dev/null
}

pid_matches() {
    [ -r "/proc/$1/cmdline" ] || return 1
    tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -F "omk-autoadd.sh" >/dev/null 2>&1
}

cleanup() {
    rm -f "$PID_FILE" 2>/dev/null
    rmdir "$LOCK_DIR" 2>/dev/null
}

if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    owner="$(cat "$PID_FILE" 2>/dev/null)"
    if [ -z "$owner" ]; then
        sleep 1
        owner="$(cat "$PID_FILE" 2>/dev/null)"
    fi
    if [ -n "$owner" ] && kill -0 "$owner" 2>/dev/null && pid_matches "$owner"; then
        exit 0
    fi
    rm -f "$PID_FILE" 2>/dev/null
    rmdir "$LOCK_DIR" 2>/dev/null
    if ! mkdir "$LOCK_DIR" 2>/dev/null; then
        exit 0
    fi
fi
echo $$ > "$PID_FILE"
trap cleanup EXIT
trap 'cleanup; exit 0' INT TERM HUP

read_auto_add() {
    val="1"
    if [ -f "$FLAGS" ]; then
        v="$(grep -E '^[[:space:]]*OMK_AUTO_ADD[[:space:]]*=' "$FLAGS" 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d " '\"")"
        [ -n "$v" ] && val="$v"
    fi
    case "$val" in
        0|false|off|no|False|OFF|NO) echo 0 ;;
        *) echo 1 ;;
    esac
}

extract_scoop() {
    [ -f "$INJECTOR" ] || return 1
    awk '
        /^[ \t]*scoop[ \t]*=/ { ins=1 }
        ins {
            line=$0
            while (match(line, /"[^"]*"/)) {
                print substr(line, RSTART+1, RLENGTH-2)
                line=substr(line, RSTART+RLENGTH)
            }
            if (index($0, "]") > 0) ins=0
        }
    ' "$INJECTOR" 2>/dev/null
}

# 返回 0=已新增，1=已在名单里，2=失败
add_scoop_pkg() {
    pkg="$1"
    [ -f "$INJECTOR" ] || return 2
    existing="$(extract_scoop)"
    if printf '%s\n' "$existing" | grep -Fxq "$pkg"; then
        return 1
    fi
    entries="$(printf '%s\n%s\n' "$existing" "$pkg")"
    newline="scoop = ["
    first=1
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        if [ "$first" -eq 1 ]; then
            newline="$newline\"$p\""
            first=0
        else
            newline="$newline, \"$p\""
        fi
    done <<EOF
$entries
EOF
    newline="$newline]"
    tmp="$INJECTOR.autoadd.$$"
    awk -v newline="$newline" '
        BEGIN { done=0; skip=0 }
        {
            if (!skip && $0 ~ /^[ \t]*scoop[ \t]*=/) {
                if (!done) { print newline; done=1 }
                if (index($0, "]") == 0) skip=1
                next
            }
            if (skip) { if (index($0, "]") > 0) skip=0; next }
            print
        }
        END { if (!done) exit 3 }
    ' "$INJECTOR" > "$tmp" 2>/dev/null
    rc=$?
    if [ "$rc" -ne 0 ] || [ ! -s "$tmp" ]; then
        rm -f "$tmp" 2>/dev/null
        return 2
    fi
    chown 1017:1017 "$tmp" 2>/dev/null
    chmod 600 "$tmp" 2>/dev/null
    mv -f "$tmp" "$INJECTOR" || { rm -f "$tmp" 2>/dev/null; return 2; }
    return 0
}

while true; do
    auto_add="$(read_auto_add)"
    if [ "$auto_add" != "1" ]; then
        rm -f "$SEEN" "$CUR" 2>/dev/null
        sleep 5
        continue
    fi
    if [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ]; then
        sleep 3
        continue
    fi

    tmp_cur="$CUR.tmp.$$"
    if ! pm list packages -3 2>/dev/null | sed -n 's/^package://p' | grep -E '^[A-Za-z0-9_.@:-]+$' | sort -u > "$tmp_cur"; then
        rm -f "$tmp_cur" 2>/dev/null
        sleep 5
        continue
    fi
    mv -f "$tmp_cur" "$CUR" 2>/dev/null || { rm -f "$tmp_cur" 2>/dev/null; sleep 5; continue; }

    if [ ! -f "$SEEN" ]; then
        cp -f "$CUR" "$SEEN" 2>/dev/null
        chmod 600 "$SEEN" 2>/dev/null
        log "baseline initialized ($(wc -l < "$SEEN" 2>/dev/null | tr -d ' ') packages)"
        rm -f "$CUR" 2>/dev/null
        sleep 5
        continue
    fi

    new_pkgs="$(awk 'NR==FNR { seen[$0]=1; next } !($0 in seen)' "$SEEN" "$CUR" 2>/dev/null)"
    if [ -n "$new_pkgs" ]; then
        added_list=""
        added_count=0
        for pkg in $new_pkgs; do
            add_scoop_pkg "$pkg"
            rc=$?
            if [ "$rc" -eq 0 ]; then
                added_list="$added_list $pkg"
                added_count=$((added_count + 1))
            elif [ "$rc" -eq 2 ]; then
                log "add_failed $pkg"
            fi
        done
        if [ "$added_count" -gt 0 ]; then
            : > "$OMK_STATE/restart.keymint" 2>/dev/null
            : > "$OMK_STATE/restart.injector" 2>/dev/null
            log "auto_added:$added_list (restart markers written)"
        fi
    fi

    if [ "$(cat "$SEEN" 2>/dev/null)" != "$(cat "$CUR" 2>/dev/null)" ]; then
        cp -f "$CUR" "$SEEN" 2>/dev/null
        chmod 600 "$SEEN" 2>/dev/null
    fi
    rm -f "$CUR" 2>/dev/null
    sleep 5
done