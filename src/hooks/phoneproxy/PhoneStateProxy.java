// SPDX-License-Identifier: GPL-3.0-or-later
// 自研：z-for-m8 SIM 推送回调（TelephonyCallback → IPhoneStateListener）代理。
//
// 背景：TelephonyManager.registerTelephonyCallback 会创建
// android.telephony.TelephonyCallback$IPhoneStateListenerStub（一个 Binder），
// 通过 ITelephonyRegistry.listenWithEventList 把 binder 交给 system_server；
// 之后 TelephonyRegistry 主动用 oneway 事务把真实的 ServiceState / SignalStrength /
// CellInfo / DataConnectionState / TelephonyDisplayInfo 推回来。
// 这些推送走的是 app 进程里的 Binder.onTransact，不经过 BinderProxy.transactNative，
// 所以光拦系统服务回包不够，必须让 system_server 推给我们的代理 binder。
//
// 用法（Rust 侧 binder.rs）：
//   1) 拦到 ITelephonyRegistry.listenWithEventList(4) 的 data parcel，调 wrapListen(data)：
//      把里面的 IPhoneStateListener binder 换成 PhoneStateProxy（同一原 binder 复用同一代理，
//      unregister 时也换回同一代理，保证 server 按 binder 相等能移除监听）。
//   2) system_server 回调进来 → onTransact → nativeOnTransact（Rust 实现）：
//      伪造 ServiceState/SignalStrength/CellInfo 等后用新 Parcel 调原 binder.transact，
//      原始回调对象（TelephonyCallback$IPhoneStateListenerStub）照常分发给 App 的 executor。
//
// 改完本文件要重新生成 ../phonestate.dex（Rust 用 include_bytes! 编进模块）：
//   javac -source 8 -target 8 -nowarn -classpath <android.jar> -d out PhoneStateProxy.java
//   d8.bat --lib <android.jar> --min-api 26 --output out out/zf/telephony/*.class
//   copy out\classes.dex ..\phonestate.dex
package zf.telephony;

import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;

import java.lang.ref.WeakReference;
import java.util.WeakHashMap;

public final class PhoneStateProxy extends Binder {
    public static final String DESCRIPTOR = "com.android.internal.telephony.IPhoneStateListener";
    private static final String REGISTRY_DESCRIPTOR = "com.android.internal.telephony.ITelephonyRegistry";
    private static final int INTERFACE_TRANSACTION = 1598968902;

    /** 原 IPhoneStateListenerStub binder → 代理 binder（弱引用；注册期间由 system_server 持有强引用）。 */
    private static final WeakHashMap<IBinder, WeakReference<IBinder>> WRAPS = new WeakHashMap<>();

    private final IBinder original;

    private PhoneStateProxy(IBinder original) {
        this.original = original;
    }

    private static synchronized IBinder getOrCreate(IBinder original) {
        WeakReference<IBinder> ref = WRAPS.get(original);
        IBinder existing = ref == null ? null : ref.get();
        if (existing != null) {
            return existing;
        }
        PhoneStateProxy proxy = new PhoneStateProxy(original);
        WRAPS.put(original, new WeakReference<IBinder>(proxy));
        return proxy;
    }

    private static synchronized IBinder lookup(IBinder original) {
        WeakReference<IBinder> ref = WRAPS.get(original);
        return ref == null ? null : ref.get();
    }

    /**
     * 解析 ITelephonyRegistry.listenWithEventList 的请求 Parcel：
     *   interfaceToken, boolean, boolean, int subId, String pkg, String featureId,
     *   IBinder listener, int[] events, boolean
     * 把 listener 位置原位替换为代理 binder（同尺寸 flat_binder_object 覆盖写）。
     * 返回 1=已替换，0=未动。
     */
    public static int wrapListen(Parcel data) {
        try {
            data.setDataPosition(0);
            // writeInterfaceToken 的底层格式：int32 strict-mode 策略 + string16 描述符。
            // readInterfaceToken 是 @hide，这里用 SDK 公开 API 等价读取。
            data.readInt();
            String token = data.readString();
            if (token == null || !token.equals(REGISTRY_DESCRIPTOR)) {
                data.setDataPosition(0);
                return 0;
            }
            data.readBoolean();
            data.readBoolean();
            data.readInt();
            data.readString();
            data.readString();
            int pos = data.dataPosition();
            IBinder original = data.readStrongBinder();
            if (original == null) {
                data.setDataPosition(0);
                return 0;
            }
            int[] events = data.createIntArray();
            boolean registering = events != null && events.length > 0;
            IBinder proxy = registering ? getOrCreate(original) : lookup(original);
            if (proxy == null) {
                data.setDataPosition(0);
                return 0;
            }
            data.setDataPosition(pos);
            data.writeStrongBinder(proxy);
            data.setDataPosition(0);
            return 1;
        } catch (Throwable t) {
            try {
                data.setDataPosition(0);
            } catch (Throwable ignored) {
            }
            return 0;
        }
    }

    @Override
    protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
        if (code == INTERFACE_TRANSACTION) {
            if (reply != null) {
                reply.writeString(DESCRIPTOR);
            }
            return true;
        }
        boolean handled = false;
        try {
            handled = nativeOnTransact(original, code, data, reply, flags);
        } catch (Throwable ignored) {
        }
        if (handled) {
            return true;
        }
        try {
            // 未伪造的回调：原样转给 App 自己的 IPhoneStateListenerStub。
            // Binder.transact 对本地 binder 会直接同步调 onTransact（不经过 IPC）。
            return original.transact(code, data, reply, flags);
        } catch (Throwable t) {
            return false;
        }
    }

    private static native boolean nativeOnTransact(IBinder original, int code, Parcel data, Parcel reply, int flags);
}
