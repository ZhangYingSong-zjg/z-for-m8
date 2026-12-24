#!/system/bin/sh
# 等待开机完成后关闭高通 thermal-engine，并抬高电池关机温度阈值到 90C
until [ "$(getprop sys.boot_completed)" = "1" ]; do
  sleep 1
done
stop thermal-engine
cur=$(cmd overlay lookup --user 0 android android:integer/config_shutdownBatteryTemperature 2>/dev/null)
if [ "$cur" != "900" ]; then
  cmd overlay fabricate --user 0 --target android --name BatteryTemp90 android:integer/config_shutdownBatteryTemperature 0x10 0x384 2>/dev/null
  cmd overlay enable --user 0 com.android.shell:BatteryTemp90 2>/dev/null
fi