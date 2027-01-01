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
//   1) 拦到 ITelephonyRegistry.listenWithEventList(4) 的请求 Parcel 后，调 rewriteListen(src)：
//      解析出各个字段，**新建一个 Parcel** 重新写入（原 Parcel 不能原位覆写：
//      Parcel.writeObject 会往 mObjects 再追加一条同偏移记录，同一偏移翻译两次会坏事），
//      其中 listener binder 换成 PhoneStateProxy（同一原 binder 复用同一代理，
//      unregister 时也换回同一代理，保证 server 按 binder 相等能移除监听）。
//      Rust 侧拿到新 Parcel 后用它调原始 transactNative，用完 recycle。
//   2) system_server 回调进来 → onTransact → nativeOnTransact（Rust 实现）：
//      伪造 ServiceState/SignalStrength/CellInfo 等后用新 Parcel 调原 binder.transact，
//      原始回调对象（TelephonyCallback$IPhoneStateListenerStub）照常分发给 App 的 executor。
//
// 注意：Android 15/16 的 Parcel.writeInterfaceToken 写的是
//   strictmode(int) + (-1)(int) + 'SYST'(0x53595354,int) + string16 token
// （老版本只有 strictmode + string16 token）。解析 token 时两种都要兼容。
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
    /** Android 15/16 Parcel 接口令牌头的魔数 'SYST'。 */
    private static final int PARCEL_HEADER_MAGIC = 0x53595354;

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
     *   interfaceToken, boolean renounceFine, boolean renounceCoarse, int subId,
     *   String pkg, String featureId, IBinder listener, int[] events, boolean notifyNow
     * 新建一个内容相同、但 listener 换成代理 binder 的 Parcel 返回；不匹配/失败返回 null。
     */
    public static Parcel rewriteListen(Parcel src) {
        if (src == null) {
            return null;
        }
        try {
            src.setDataPosition(0);
            src.readInt(); // strictmode policy
            int afterPolicy = src.dataPosition();
            String token = null;
            int w1 = src.readInt();
            if (w1 == -1) {
                // Android 15/16 头：policy(int), -1(int), 'SYST'(int), string16 token
                int w2 = src.readInt();
                if (w2 == PARCEL_HEADER_MAGIC) {
                    token = src.readString();
                }
            } else if (w1 >= 0) {
                // 老格式：policy(int) 后直接是 string16 token
                src.setDataPosition(afterPolicy);
                token = src.readString();
            }
            if (token == null || !token.equals(REGISTRY_DESCRIPTOR)) {
                return null;
            }
            boolean b1 = src.readBoolean();
            boolean b2 = src.readBoolean();
            int subId = src.readInt();
            String pkg = src.readString();
            String featureId = src.readString();
            IBinder original = src.readStrongBinder();
            if (original == null) {
                return null;
            }
            int[] events = src.createIntArray();
            boolean notifyNow = src.readBoolean();
            boolean registering = events != null && events.length > 0;
            IBinder proxy = registering ? getOrCreate(original) : lookup(original);
            if (proxy == null) {
                return null;
            }
            Parcel out = Parcel.obtain();
            out.writeInterfaceToken(REGISTRY_DESCRIPTOR);
            out.writeBoolean(b1);
            out.writeBoolean(b2);
            out.writeInt(subId);
            out.writeString(pkg);
            out.writeString(featureId);
            out.writeStrongBinder(proxy);
            out.writeIntArray(events);
            out.writeBoolean(notifyNow);
            return out;
        } catch (Throwable t) {
            return null;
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
