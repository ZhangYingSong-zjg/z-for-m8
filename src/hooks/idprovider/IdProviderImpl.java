// SPDX-License-Identifier: GPL-3.0-or-later
// 自研：z-for-m8 的 OAID 兜底 —— 小米 com.android.id.impl.IdProviderImpl 替身类。
//
// 背景：快手（com.kuaishou.nebula）识别到厂商是小米后，只反射
//   Class.forName("com.android.id.impl.IdProviderImpl").newInstance()
//   .getOAID(Context)   （见 v88.a）
// LineageOS 没有这个类，快手拿到 ClassNotFound 就放弃、不会兜底去走 MSA。
// z-for-m8 在目标 App 进程里用 InMemoryDexClassLoader 加载本类所在的 dex，
// 把它的 dexElements 合并进 App 的 PathClassLoader，再由 Rust 侧往静态字段
// sOaid / sVaid / sAaid / sUdid 写本轮配置值。
//
// 改完本文件要重新生成 ../idprovider.dex（Rust 用 include_bytes! 编进模块）：
//   javac -source 8 -target 8 -nowarn -classpath <android.jar> -d out IdProviderImpl.java
//   d8.bat --lib <android.jar> --min-api 26 --output out out/com/android/id/impl/*.class
//   copy out\classes.dex ..\idprovider.dex
package com.android.id.impl;

import android.content.Context;

public class IdProviderImpl {
    public static volatile String sOaid = "";
    public static volatile String sVaid = "";
    public static volatile String sAaid = "";
    public static volatile String sUdid = "";

    public String getOAID(Context context) {
        return sOaid;
    }

    public String getVAID(Context context) {
        return sVaid;
    }

    public String getAAID(Context context) {
        return sAaid;
    }

    public String getUDID(Context context) {
        return sUdid;
    }

    public boolean isSupported() {
        return true;
    }
}
