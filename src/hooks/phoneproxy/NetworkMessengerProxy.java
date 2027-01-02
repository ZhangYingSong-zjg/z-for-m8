// SPDX-License-Identifier: GPL-3.0-or-later
// 自研：z-for-m8 VPN 隐藏——ConnectivityManager 网络回调代理。
//
// Android 15 的 ConnectivityManager.registerNetworkCallback / requestNetwork 会把
// 一个 Messenger（IMessenger binder）交给 system_server，系统通过
// IMessenger.send(Message) 把 NetworkCapabilities/LinkProperties 放在 Message 的
// Bundle 里回调回来。本代理替换掉原 Messenger 的 binder，收到回调后先把其中的
// NetworkCapabilities/LinkProperties 交给 native scrubbing（和同步接口同一套清洗），
// 再转发回原 Messenger binder。
package zf.telephony;

import android.net.LinkProperties;
import android.net.NetworkCapabilities;
import android.os.Binder;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Message;
import android.os.Messenger;
import android.os.Parcel;
import android.os.Parcelable;
import android.util.Log;

import java.lang.ref.WeakReference;
import java.util.WeakHashMap;

public final class NetworkMessengerProxy extends Binder {
    private static final String DESCRIPTOR = "android.os.IMessenger";
    private static final String CONNECTIVITY_DESCRIPTOR = "android.net.IConnectivityManager";
    private static final int INTERFACE_TRANSACTION = 1598968902;
    private static final int TRANSACTION_SEND = 1;
    private static final int PARCEL_HEADER_MAGIC = 0x53595354;

    private static final WeakHashMap<IBinder, WeakReference<IBinder>> WRAPS = new WeakHashMap<>();

    private final IBinder original;

    private NetworkMessengerProxy(IBinder original) {
        this.original = original;
    }

    private static synchronized IBinder getOrCreate(IBinder original) {
        WeakReference<IBinder> ref = WRAPS.get(original);
        IBinder existing = ref == null ? null : ref.get();
        if (existing != null) {
            return existing;
        }
        NetworkMessengerProxy proxy = new NetworkMessengerProxy(original);
        WRAPS.put(original, new WeakReference<>(proxy));
        return proxy;
    }

    /**
     * 解析 IConnectivityManager.listenForNetwork 的请求 Parcel：
     *   NetworkCapabilities, Messenger, IBinder, int, String, String, int
     * 生成把 Messenger 的 binder 换成 NetworkMessengerProxy 的新 Parcel。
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
                int w2 = src.readInt();
                if (w2 == PARCEL_HEADER_MAGIC) {
                    token = src.readString();
                }
            } else if (w1 >= 0) {
                src.setDataPosition(afterPolicy);
                token = src.readString();
            }
            if (token == null || !token.equals(CONNECTIVITY_DESCRIPTOR)) {
                return null;
            }
            NetworkCapabilities nc = null;
            if (src.readInt() != 0) {
                nc = NetworkCapabilities.CREATOR.createFromParcel(src);
            }
            Messenger messenger = null;
            if (src.readInt() != 0) {
                messenger = Messenger.CREATOR.createFromParcel(src);
            }
            IBinder binder = src.readStrongBinder();
            int i1 = src.readInt();
            String pkg = src.readString();
            String tag = src.readString();
            int i2 = src.readInt();
            if (messenger == null) {
                return null;
            }
            IBinder orig = messenger.getBinder();
            if (orig == null) {
                return null;
            }
            IBinder proxy = getOrCreate(orig);
            Parcel out = Parcel.obtain();
            out.writeInterfaceToken(CONNECTIVITY_DESCRIPTOR);
            if (nc == null) {
                out.writeInt(0);
            } else {
                out.writeInt(1);
                nc.writeToParcel(out, 0);
            }
            out.writeInt(1);
            new Messenger(proxy).writeToParcel(out, 0);
            out.writeStrongBinder(binder);
            out.writeInt(i1);
            out.writeString(pkg);
            out.writeString(tag);
            out.writeInt(i2);
            return out;
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * 解析 IConnectivityManager.requestNetwork 的请求 Parcel：
     *   int, NetworkCapabilities, int, Messenger, int, IBinder, int, int, String, String, int
     * 生成把 Messenger 的 binder 换成 NetworkMessengerProxy 的新 Parcel。
     */
    public static Parcel rewriteRequest(Parcel src) {
        if (src == null) {
            return null;
        }
        try {
            src.setDataPosition(0);
            src.readInt();
            int afterPolicy = src.dataPosition();
            String token = null;
            int w1 = src.readInt();
            if (w1 == -1) {
                int w2 = src.readInt();
                if (w2 == PARCEL_HEADER_MAGIC) {
                    token = src.readString();
                }
            } else if (w1 >= 0) {
                src.setDataPosition(afterPolicy);
                token = src.readString();
            }
            if (token == null || !token.equals(CONNECTIVITY_DESCRIPTOR)) {
                return null;
            }
            int a = src.readInt();
            NetworkCapabilities nc = null;
            if (src.readInt() != 0) {
                nc = NetworkCapabilities.CREATOR.createFromParcel(src);
            }
            int b = src.readInt();
            Messenger messenger = null;
            if (src.readInt() != 0) {
                messenger = Messenger.CREATOR.createFromParcel(src);
            }
            int c = src.readInt();
            IBinder binder = src.readStrongBinder();
            int d = src.readInt();
            int e = src.readInt();
            String pkg = src.readString();
            String tag = src.readString();
            int f = src.readInt();
            if (messenger == null) {
                return null;
            }
            IBinder orig = messenger.getBinder();
            if (orig == null) {
                return null;
            }
            IBinder proxy = getOrCreate(orig);
            Parcel out = Parcel.obtain();
            out.writeInterfaceToken(CONNECTIVITY_DESCRIPTOR);
            out.writeInt(a);
            if (nc == null) {
                out.writeInt(0);
            } else {
                out.writeInt(1);
                nc.writeToParcel(out, 0);
            }
            out.writeInt(b);
            out.writeInt(1);
            new Messenger(proxy).writeToParcel(out, 0);
            out.writeInt(c);
            out.writeStrongBinder(binder);
            out.writeInt(d);
            out.writeInt(e);
            out.writeString(pkg);
            out.writeString(tag);
            out.writeInt(f);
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
        if (code != TRANSACTION_SEND) {
            try {
                return original.transact(code, data, reply, flags);
            } catch (Throwable t) {
                return false;
            }
        }
        try {
            data.enforceInterface(DESCRIPTOR);
            Message msg = null;
            if (data.readInt() != 0) {
                msg = Message.CREATOR.createFromParcel(data);
            }
            if (msg == null) {
                return true;
            }
            Log.i("ZFNMProxy", "send what=" + msg.what + " data=" + (msg.getData() == null ? "null" : msg.getData().keySet()) + " orig=" + original);
            scrubMessage(msg);
            Parcel out = Parcel.obtain();
            out.writeInterfaceToken(DESCRIPTOR);
            out.writeInt(1);
            msg.writeToParcel(out, 0);
            boolean ok = original.transact(TRANSACTION_SEND, out, reply, flags);
            out.recycle();
            return ok;
        } catch (Throwable t) {
            Log.e("ZFNMProxy", "onTransact failed", t);
            return true;
        }
    }

    private static void scrubMessage(Message msg) {
        try {
            Bundle b = msg.getData();
            if (b == null) {
                return;
            }
            b.setClassLoader(NetworkCapabilities.class.getClassLoader());
            Parcelable nc = b.getParcelable("NetworkCapabilities");
            if (nc instanceof NetworkCapabilities) {
                nativeScrubCapabilities((NetworkCapabilities) nc);
                b.putParcelable("NetworkCapabilities", nc);
            }
            Parcelable lp = b.getParcelable("LinkProperties");
            if (lp instanceof LinkProperties) {
                nativeScrubLinkProperties((LinkProperties) lp);
                b.putParcelable("LinkProperties", lp);
            }
        } catch (Throwable t) {
            Log.e("ZFNMProxy", "scrubMessage failed", t);
        }
    }

    private static native void nativeScrubCapabilities(NetworkCapabilities nc);

    private static native void nativeScrubLinkProperties(LinkProperties lp);
}
