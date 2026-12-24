#!/system/bin/sh
# 群控最小设备端 agent v0.1
# 依赖：Android 自带 curl / base64 / sh；配置从 /data/adb/farm/agent.conf 读取。

CONF="${FARM_AGENT_CONF:-/data/adb/farm/agent.conf}"
[ -f "$CONF" ] && . "$CONF"

: "${FARM_URL:=http://127.0.0.1:8787}"
: "${FARM_TOKEN:?缺少 FARM_TOKEN}"
: "${DEVICE_ID:=$(getprop ro.serialno)}"
: "${DEVICE_NAME:=$(getprop ro.product.model 2>/dev/null)}"
: "${DEVICE_GROUP:=未分组}"
: "${POLL_INTERVAL:=2}"
: "${HEARTBEAT_INTERVAL:=10}"

FARM_DIR="${FARM_DIR:-/data/adb/farm}"
LOG="$FARM_DIR/logs/agent.log"

mkdir -p "$FARM_DIR/logs" "$FARM_DIR/profiles/$DEVICE_ID"
# 单实例保护：避免重复拉起多个 agent 抢同一条命令/同时改 config.toml
LOCK_DIR="$FARM_DIR/agent.lock"
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    old_pid="$(cat "$LOCK_DIR/pid" 2>/dev/null)"
    if [ -n "$old_pid" ] && [ "$old_pid" != "$$" ] && kill -0 "$old_pid" 2>/dev/null; then
        exit 0
    fi
    rm -rf "$LOCK_DIR"
    mkdir "$LOCK_DIR" 2>/dev/null || exit 0
fi
echo $$ > "$LOCK_DIR/pid"
echo $$ > "$FARM_DIR/agent.pid"

log() {
    echo "$(date '+%m-%d %H:%M:%S') $*" >> "$LOG"
}

esc() {
    printf '%s' "$1" | tr '\n' ' ' | sed 's/\\/\\\\/g; s/"/\\"/g'
}

api() {
    curl -sS -m 8 -H "Authorization: Bearer $FARM_TOKEN" \
        -H "Content-Type: application/json" "$@" 2>/dev/null
}

register() {
    body=$(printf '{"id":"%s","name":"%s","group":"%s","info":{"model":"%s","android":"%s","agent":"shell-v0.2"}}' \
        "$(esc "$DEVICE_ID")" "$(esc "$DEVICE_NAME")" "$(esc "$DEVICE_GROUP")" \
        "$(esc "$(getprop ro.product.model 2>/dev/null)")" \
        "$(esc "$(getprop ro.build.version.release 2>/dev/null)")")
    resp=$(api -X POST "$FARM_URL/api/devices/register" -d "$body")
    echo "$resp" | grep -q '"ok":true'
}

heartbeat() {
    bat=$(dumpsys battery 2>/dev/null)
    lvl=$(printf '%s\n' "$bat" | awk -F': *' '/level:/ { print $2; exit }')
    tmp=$(printf '%s\n' "$bat" | awk -F': *' '/temperature:/ { print $2; exit }')
    [ -n "$lvl" ] || lvl=0
    [ -n "$tmp" ] || tmp=0
    fg=$(dumpsys activity activities 2>/dev/null | sed -n 's/.*topResumedActivity=.* u0 \([^/ ]*\)\/.*/\1/p' | head -n 1)
    body=$(printf '{"battery":%s,"temp":%s,"foreground":"%s"}' "$lvl" "$tmp" "$(esc "$fg")")
    api -X POST "$FARM_URL/api/devices/$DEVICE_ID/heartbeat" -d "$body" >/dev/null
}

run_command() {
    ctype="$1"
    payload="$2"
    out=""
    code=0
    case "$ctype" in
        ping)
            out="pong"
            ;;
        shell)
            out=$(sh -c "$payload" 2>&1)
            code=$?
            ;;
        app.start)
            out=$(monkey -p "$payload" -c android.intent.category.LAUNCHER 1 2>&1)
            code=$?
            ;;
        app.stop)
            out=$(am force-stop "$payload" 2>&1)
            code=$?
            ;;
        spoof.apply)
            oldifs=$IFS
            IFS='	'
            set -- $payload
            IFS=$oldifs
            pkg="$1"
            tpl="$2"
            seed="$3"
            serial="$4"
            aid="$5"
            wmac="$6"
            ssid="$7"
            bssid="$8"
            ip="$9"
            tz="${10}"
            lat="${11}"
            lon="${12}"
            imei="${13}"
            btmac="${14}"
            oaid="${15}"
            idb64="${16}"
            if [ -x "$FARM_DIR/spoofctl" ] && [ -n "$pkg" ] && [ -n "$tpl" ]; then
                mkdir -p "$FARM_DIR/profiles/$DEVICE_ID"
                tmp_profile="$FARM_DIR/profiles/$DEVICE_ID/$pkg.json.tmp"
                prof_ok=0
                if printf '%s' "$idb64" | base64 -d > "$tmp_profile" 2>/dev/null; then
                    prof_ok=1
                fi
                out=$("$FARM_DIR/spoofctl" apply "$pkg" "$tpl" "$seed" "$serial" "$aid" "$wmac" "$ssid" "$bssid" "$ip" "$tz" "$lat" "$lon" "$imei" "$btmac" "$oaid" 2>&1)
                code=$?
                if [ "$code" -eq 0 ]; then
                    if [ "$prof_ok" -eq 1 ]; then
                        mv "$tmp_profile" "$FARM_DIR/profiles/$DEVICE_ID/$pkg.json"
                        out="$out; profile_saved=1 identity_hook=native serial_hook=applied"
                        [ -x "$FARM_DIR/oaid-sync" ] && "$FARM_DIR/oaid-sync"
                    else
                        rm -f "$tmp_profile"
                        out="$out; warning: profile json write failed"
                    fi
                else
                    rm -f "$tmp_profile"
                fi
            else
                out="spoofctl missing or payload invalid"
                code=1
            fi
            ;;
        spoof.remove)
            pkg="$payload"
            if [ -x "$FARM_DIR/spoofctl" ]; then
                out=$("$FARM_DIR/spoofctl" remove "$pkg" 2>&1)
                code=$?
                rm -f "$FARM_DIR/profiles/$DEVICE_ID/$pkg.json"
                [ -x "$FARM_DIR/oaid-sync" ] && "$FARM_DIR/oaid-sync"
            else
                out="spoofctl missing"
                code=1
            fi
            ;;
        *)
            out="unknown command type: $ctype"
            code=2
            ;;
    esac
    if [ "$code" -eq 0 ]; then ok=true; else ok=false; fi
    out_trim=$(printf '%s' "$out" | head -c 8000)
    ob64=$(printf '%s' "$out_trim" | base64 | tr -d '\n')
    body=$(printf '{"ok":%s,"code":%s,"msg":"done","output_b64":"%s"}' "$ok" "$code" "$ob64")
    api -X POST "$FARM_URL/api/commands/$cid/result" -d "$body" >/dev/null
    log "cmd $cid [$ctype] code=$code out=$(printf '%s' "$out_trim" | tr '\n' ' ' | head -c 120)"
}

log "agent start id=$DEVICE_ID name=$DEVICE_NAME url=$FARM_URL"
while ! register; do
    log "register failed, retry in 3s"
    sleep 3
done
log "registered"

last_hb=0
while true; do
    now=$(date +%s)
    if [ $((now - last_hb)) -ge "$HEARTBEAT_INTERVAL" ]; then
        heartbeat
        last_hb=$now
    fi

    resp=$(api -X POST "$FARM_URL/api/devices/$DEVICE_ID/commands/claim" -d '{}')
    cid=$(printf '%s' "$resp" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')
    if [ -n "$cid" ]; then
        ctype=$(printf '%s' "$resp" | sed -n 's/.*"type":"\([^"]*\)".*/\1/p')
        payload_b64=$(printf '%s' "$resp" | sed -n 's/.*"payload":"\([^"]*\)".*/\1/p')
        payload=$(printf '%s' "$payload_b64" | base64 -d 2>/dev/null)
        run_command "$ctype" "$payload"
    else
        sleep "$POLL_INTERVAL"
    fi
done