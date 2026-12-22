package dev.terbax.mobile

/**
 * Native JNI declarations implemented in `apps/mobile/src/android_bridge.rs`.
 */
object TerbaxBridge {
    const val NET_OFFLINE = 0
    const val NET_ONLINE = 1
    const val NET_CHANGED = 2

    const val TRANSPORT_UNKNOWN = 0
    const val TRANSPORT_WIFI = 1
    const val TRANSPORT_CELLULAR = 2
    const val TRANSPORT_ETHERNET = 3
    const val TRANSPORT_VPN = 4

    const val MEM_MODERATE = 1
    const val MEM_CRITICAL = 2

    @JvmStatic
    external fun nativeOnNetworkChanged(state: Int, transport: Int, metered: Boolean)

    @JvmStatic
    external fun nativeOnMemoryTrim(level: Int)

    @JvmStatic
    external fun nativeOnScreenLockChanged(locked: Boolean)

    @JvmStatic
    external fun nativeOnKeyboardHeight(visible: Boolean, heightDp: Float, safeBottomDp: Float)

    @JvmStatic
    external fun nativeOnBackPressed()

    @JvmStatic
    external fun nativeOnDocumentOpened()
}
