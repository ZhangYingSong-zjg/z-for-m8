#!/system/bin/sh
# 等待开机完成后按配置关闭高通 thermal-engine，并设置电池关机温度阈值
FLAGS="/data/adb/z-for-m8/config/submodules.conf"
[ -f "$FLAGS" ] && . "$FLAGS"
: "${THERMAL_OFF:=1}"
: "${THERMAL_SHUTDOWN_TEMP:=90}"

TEMP="$THERMAL_SHUTDOWN_TEMP"
case "$TEMP" in ''|*[!0-9]*) TEMP=90 ;; esac
[ "$TEMP" -lt 50 ] && TEMP=50
[ "$TEMP" -gt 100 ] && TEMP=100
VAL=$((TEMP * 10))
HEX=$(printf '0x%x' "$VAL")
NAME="BatteryTemp${TEMP}"
STATE="/data/adb/z-for-m8/config/.thermal_overlay"

if [ "$THERMAL_OFF" != "1" ]; then
  # 关闭「温控关闭」：撤掉之前生成的 overlay，并恢复 thermal-engine
  old="$(cat "$STATE" 2>/dev/null)"
  [ -n "$old" ] && cmd overlay disable --user 0 "com.android.shell:$old" 2>/dev/null
  cmd overlay disable --user 0 com.android.shell:BatteryTemp90 2>/dev/null
  rm -f "$STATE"
  start thermal-engine 2>/dev/null
  exit 0
fi

until [ "$(getprop sys.boot_completed)" = "1" ]; do
  sleep 1
done
stop thermal-engine

old="$(cat "$STATE" 2>/dev/null)"
if [ -n "$old" ] && [ "$old" != "$NAME" ]; then
  cmd overlay disable --user 0 "com.android.shell:$old" 2>/dev/null
fi
if [ "$old" != "$NAME" ]; then
  cmd overlay disable --user 0 com.android.shell:BatteryTemp90 2>/dev/null
fi

cur=$(cmd overlay lookup --user 0 android android:integer/config_shutdownBatteryTemperature 2>/dev/null)
if [ "$cur" != "$VAL" ] || [ "$old" != "$NAME" ]; then
  cmd overlay fabricate --user 0 --target android --name "$NAME" android:integer/config_shutdownBatteryTemperature 0x10 "$HEX" 2>/dev/null
  cmd overlay enable --user 0 "com.android.shell:$NAME" 2>/dev/null
  printf '%s' "$NAME" > "$STATE"
fi