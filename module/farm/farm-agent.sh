#!/system/bin/sh
# 群控设备端 agent v0.4
# 功能：命令轮询/回执、改参下发、应用列表读取、全局 VPN 下自动维护总控局域网绕过、代理出口 IP 读取上报。
# 依赖：Android 自带 ip / iptables / curl / base64 / sh；配置从 /data/adb/farm/agent.conf 读取。

CONF="${FARM_AGENT_CONF:-/data/adb/farm/agent.conf}"
[ -f "$CONF" ] && . "$CONF"

: "${FARM_URL:=http://127.0.0.1:8787}"
: "${FARM_TOKEN:?缺少 FARM_TOKEN}"
: "${DEVICE_ID:=$(getprop ro.serialno)}"
: "${DEVICE_NAME:=$(getprop ro.product.model 2>/dev/null)}"
: "${DEVICE_GROUP:=未分组}"
: "${POLL_INTERVAL:=2}"
: "${HEARTBEAT_INTERVAL:=10}"
: "${EXIT_PROBE_INTERVAL:=30}"
: "${EXITIP_URLS:=http://ifconfig.me/ip http://ip.3322.net http://myip.ipip.net}"

FARM_DIR="${FARM_DIR:-/data/adb/farm}"
LOG="$FARM_DIR/logs/agent.log"
EXIT_CACHE="$FARM_DIR/exit_ip.cache"
BYPASS_STATE="$FARM_DIR/vpn_bypass.state"
FARM_HOST=$(printf '%s' "$FARM_URL" | sed -n 's#^[A-Za-z][A-Za-z0-9+.-]*://\([^/:?#]*\).*#\1#p')

mkdir -p "$FARM_DIR/logs" "$FARM_DIR/profiles/$DEVICE_ID"
echo $$ > "$FARM_DIR/agent.pid"

log() {
    echo "$(date '+%m-%d %H:%M:%S') $*" >> "$LOG"
}

esc() {
    printf '%s' "$1" | tr '\n' ' ' | sed 's/\\/\\\\/g; s/"/\\"/g'
}

is_valid_ipv4() {
    printf '%s\n' "$1" | awk -F. '
        NF == 4 {
            for (i = 1; i <= 4; i++) {
                if ($i !~ /^[0-9]+$/ || ($i + 0) > 255) exit 1
            }
            exit 0
        }
        { exit 1 }
    '
}

api() {
    curl -sS -m 8 -H "Authorization: Bearer $FARM_TOKEN" \
        -H "Content-Type: application/json" "$@" 2>/dev/null
}

detect_physical_iface() {
    cands=$(ip link show up 2>/dev/null | awk -F': ' '/^[0-9]+: / {print $2}' | cut -d@ -f1 \
        | grep -Ev '^(lo|tun[0-9]*|dummy[0-9]*|ifb[0-9]*|rmnet[0-9A-Za-z_]*|sit[0-9]*|ip6tnl[0-9]*|gre[0-9]*|ppp[0-9]*|wg[0-9]*)$')
    for iface in $cands; do
        if ip route show table "$iface" 2>/dev/null | grep -q '^default'; then
            printf '%s' "$iface"
            return 0
        fi
    done
    for iface in $cands; do
        case "$iface" in
            wlan*|eth*|usb*) printf '%s' "$iface"; return 0 ;;
        esac
    done
    return 1
}

cleanup_vpn_bypass() {
    rules=$(ip rule show 2>/dev/null | awk '
        $1 ~ /^12900:/ {
            to = ""; via = ""
            for (i = 1; i <= NF; i++) {
                if ($i == "to") to = $(i + 1)
                if ($i == "lookup") via = $(i + 1)
            }
            if (to != "" && via != "") print to, via
        }
    ')
    if [ -n "$rules" ]; then
        printf '%s\n' "$rules" | while read -r to via; do
            [ -n "$to" ] && [ -n "$via" ] && ip rule del pref 12900 to "$to" lookup "$via" 2>/dev/null
        done
        log "vpn bypass cleaned"
    fi
    rm -f "$BYPASS_STATE"
}

ensure_vpn_bypass() {
    # 没有 tun0 时清掉旧的 12900 规则，保持策略路由干净
    if ! ip link show tun0 >/dev/null 2>&1; then
        if [ -f "$BYPASS_STATE" ]; then
            cleanup_vpn_bypass
        fi
        return 0
    fi
    host="${FARM_HOST:-}"
    [ -n "$host" ] || return 0
    case "$host" in
        *[!0-9.]*)
            resolved=$(ping -c 1 -W 2 "$host" 2>/dev/null | sed -n 's/^PING [^ ]* (\([0-9.]*\)).*/\1/p' | head -n 1)
            host="$resolved"
            ;;
    esac
    is_valid_ipv4 "$host" || return 0
    iface=$(detect_physical_iface)
    [ -n "$iface" ] || return 0

    # 只绕过总控 IP/32（或配置的局域网 IP/32），不要整段绕过 172.16/12，避免断 VPN DNS
    active=$(ip rule show 2>/dev/null | grep -E "^12900:.* to ${host}(/32)? lookup ${iface}( |$)" | head -n 1)
    if [ -z "$active" ]; then
        cleanup_vpn_bypass
        if ip rule add pref 12900 to "$host/32" lookup "$iface" 2>/dev/null; then
            printf 'host=%s\niface=%s\nts=%s\n' "$host" "$iface" "$(date +%s)" > "$BYPASS_STATE"
            log "vpn bypass on: to $host lookup $iface"
        fi
    fi
}

fetch_exit_ip() {
    for url in $EXITIP_URLS; do
        raw=$(curl -4 -s --connect-timeout 2 --max-time 3 "$url" 2>/dev/null)
        ip=$(printf '%s\n' "$raw" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1)
        if [ -n "$ip" ] && is_valid_ipv4 "$ip"; then
            printf '%s' "$ip"
            return 0
        fi
    done
    return 1
}

collect_exit_ip() {
    ip=$(fetch_exit_ip)
    if ! is_valid_ipv4 "$ip"; then
        # 读取失败时保留上一次缓存，避免心跳把已有出口信息冲掉
        [ -f "$EXIT_CACHE" ] && cat "$EXIT_CACHE"
        return 1
    fi
    # 出口 IP 取到之后再判断代理状态，避免 VPN 刚连上/刚断开时两个值不一致
    route_dev=$(ip route get 223.5.5.5 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }}')
    proxy=0
    case "$route_dev" in
        tun*) proxy=1 ;;
    esac
    if [ "$proxy" = "0" ] && iptables -t nat -S OUTPUT 2>/dev/null | grep -Eq 'REDIRECT.*--to-ports 812[0-9]'; then
        proxy=1
    fi
    iface=$(detect_physical_iface)
    ts=$(date +%s)
    tmp="$EXIT_CACHE.tmp.$$"
    {
        printf 'exit_ip=%s\n' "$ip"
        printf 'proxy=%s\n' "$proxy"
        printf 'route_dev=%s\n' "$route_dev"
        printf 'iface=%s\n' "$iface"
        printf 'ts=%s\n' "$ts"
    } > "$tmp"
    mv -f "$tmp" "$EXIT_CACHE"
    cat "$EXIT_CACHE"
    return 0
}

register() {
    body=$(printf '{"id":"%s","name":"%s","group":"%s","info":{"model":"%s","android":"%s","agent":"shell-v0.4"}}' \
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
    exit_info=""
    if [ -f "$EXIT_CACHE" ]; then
        e_ip=$(sed -n 's/^exit_ip=//p' "$EXIT_CACHE" | head -n 1)
        e_proxy=$(sed -n 's/^proxy=//p' "$EXIT_CACHE" | head -n 1)
        e_route=$(sed -n 's/^route_dev=//p' "$EXIT_CACHE" | head -n 1)
        if is_valid_ipv4 "$e_ip"; then
            e_proxy_bool=false
            [ "$e_proxy" = "1" ] && e_proxy_bool=true
            exit_info=$(printf ',"info":{"exit_ip":"%s","exit_proxy":%s,"exit_route":"%s"}' "$e_ip" "$e_proxy_bool" "$(esc "$e_route")")
        fi
    fi
    body=$(printf '{"battery":%s,"temp":%s,"foreground":"%s"%s}' "$lvl" "$tmp" "$(esc "$fg")" "$exit_info")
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
        app.list)
            out=$(pm list packages -3 2>/dev/null | sed -n 's/^package://p' | sort -u)
            code=$?
            ;;
        exitip.get)
            out=$(collect_exit_ip 2>&1)
            code=$?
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
            net="$7"
            carrier="$8"
            ip="$9"
            tz="${10}"
            lat="${11}"
            lon="${12}"
            imei="${13}"
            bt="${14}"
            oaid="${15}"
            idb64="${16}"
            batt="${17}"
            temp="${18}"
            charging="${19}"
            headset="${20}"
            if [ -x "$FARM_DIR/spoofctl" ] && [ -n "$pkg" ] && [ -n "$tpl" ]; then
                mkdir -p "$FARM_DIR/profiles/$DEVICE_ID"
                tmp_profile="$FARM_DIR/profiles/$DEVICE_ID/$pkg.json.tmp"
                prof_ok=0
                if printf '%s' "$idb64" | base64 -d > "$tmp_profile" 2>/dev/null; then
                    prof_ok=1
                fi
                out=$("$FARM_DIR/spoofctl" apply "$pkg" "$tpl" "$seed" "$serial" "$aid" "$wmac" "$net" "$carrier" "$ip" "$tz" "$lat" "$lon" "$imei" "$bt" "$oaid" "$batt" "$temp" "$charging" "$headset" 2>&1)
                code=$?
                if [ "$code" -eq 0 ]; then
                    if [ "$prof_ok" -eq 1 ]; then
                        mv "$tmp_profile" "$FARM_DIR/profiles/$DEVICE_ID/$pkg.json"
                        out="$out; profile_saved=1 identity_hook=native serial_hook=applied"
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
            else
                out="spoofctl missing"
                code=1
            fi
            ;;
        submodule.read)
            if [ -x "$FARM_DIR/submodulectl" ]; then
                out=$("$FARM_DIR/submodulectl" read 2>&1)
                code=$?
            else
                out="submodulectl missing"
                code=1
            fi
            ;;
        submodule.write)
            oldifs=$IFS
            IFS='|'
            set -- $payload
            IFS=$oldifs
            if [ -x "$FARM_DIR/submodulectl" ]; then
                out=$("$FARM_DIR/submodulectl" write "$1" "$2" "$3" "$4" "$5" 2>&1)
                code=$?
            else
                out="submodulectl missing"
                code=1
            fi
            ;;
        submodule.action)
            if [ -x "$FARM_DIR/submodulectl" ]; then
                out=$("$FARM_DIR/submodulectl" action "$payload" 2>&1)
                code=$?
            else
                out="submodulectl missing"
                code=1
            fi
            ;;
        *)
            out="unknown command type: $ctype"
            code=2
            ;;
    esac
    if [ "$code" -eq 0 ]; then ok=true; else ok=false; fi
    out_limit=24000
    [ "$ctype" = "submodule.read" ] && out_limit=240000
    out_trim=$(printf '%s' "$out" | head -c "$out_limit")
    ob64=$(printf '%s' "$out_trim" | base64 | tr -d '\n')
    body=$(printf '{"ok":%s,"code":%s,"msg":"done","output_b64":"%s"}' "$ok" "$code" "$ob64")
    api -X POST "$FARM_URL/api/commands/$cid/result" -d "$body" >/dev/null
    log "cmd $cid [$ctype] code=$code out=$(printf '%s' "$out_trim" | tr '\n' ' ' | head -c 120)"
}

log "agent start id=$DEVICE_ID name=$DEVICE_NAME url=$FARM_URL"
ensure_vpn_bypass
while ! register; do
    log "register failed, retry in 3s"
    sleep 3
done
log "registered"

last_hb=0
last_exit_probe=0
while true; do
    # 全局 VPN 连接/断开后自动维护总控的局域网绕过规则
    ensure_vpn_bypass

    now=$(date +%s)
    if [ $((now - last_exit_probe)) -ge "$EXIT_PROBE_INTERVAL" ]; then
        collect_exit_ip >/dev/null 2>&1
        last_exit_probe=$now
    fi
    if [ $((now - last_hb)) -ge "$HEARTBEAT_INTERVAL" ]; then
        heartbeat
        last_hb=$now
    fi

    resp=$(api -X POST "$FARM_URL/api/devices/$DEVICE_ID/commands/claim" -d '{}')
    # 避免 sed 在几十 KB 的单行 JSON 上回溯卡死：直接用 shell 参数展开截取字段
    cid=""
    case "$resp" in
        *'"id":"'*)
            cid="${resp#*'"id":"'}"
            cid="${cid%%'"'*}"
            ;;
    esac
    if [ -n "$cid" ]; then
        ctype=""
        case "$resp" in
            *'"type":"'*)
                ctype="${resp#*'"type":"'}"
                ctype="${ctype%%'"'*}"
                ;;
        esac
        payload_b64=""
        case "$resp" in
            *'"payload":"'*)
                payload_b64="${resp#*'"payload":"'}"
                payload_b64="${payload_b64%%'"'*}"
                ;;
        esac
        payload=$(printf '%s' "$payload_b64" | base64 -d 2>/dev/null)
        run_command "$ctype" "$payload"
    else
        sleep "$POLL_INTERVAL"
    fi
done