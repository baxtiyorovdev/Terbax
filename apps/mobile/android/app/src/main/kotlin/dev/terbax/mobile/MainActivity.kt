package dev.terbax.mobile

import android.app.Activity
import android.app.NativeActivity
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentCallbacks2
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.provider.OpenableColumns
import androidx.core.content.FileProvider
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Android NativeActivity subclass hosting the Slint Rust library (`libterbax_mobile.so`).
 *
 * Responsibilities:
 * - Android Storage Access Framework (`ACTION_OPEN_DOCUMENT` / `ACTION_CREATE_DOCUMENT`)
 * - Android Share Sheet (`Intent.ACTION_SEND` via `FileProvider`)
 * - System Clipboard (`ClipboardManager`)
 * - Network reachability (`ConnectivityManager.NetworkCallback`)
 * - Screen lock detection (`ACTION_SCREEN_OFF` / `ACTION_USER_PRESENT`)
 * - Memory pressure forwarding (`onTrimMemory`)
 * - Soft keyboard (IME) inset forwarding (`WindowInsetsCompat`)
 *
 * Sensitive SSH keys are NEVER stored in plain SharedPreferences; Rust delegates
 * key material directly to Android Keystore via `platform::AndroidKeystoreStore`.
 */
class MainActivity : NativeActivity() {
    companion object {
        private const val REQ_OPEN_DOCUMENT = 1001
        private const val REQ_CREATE_DOCUMENT = 1002
        private const val MAX_PICKED_FILE_BYTES = 32 * 1024 * 1024 // 32 MiB safety cap

        init {
            System.loadLibrary("terbax_mobile")
        }
    }

    private var connectivityManager: ConnectivityManager? = null
    private var lastTransport: Int = TerbaxBridge.TRANSPORT_UNKNOWN
    private var screenReceiverRegistered = false

    private val openLatch = AtomicReference<CountDownLatch?>()
    private val openBytes = AtomicReference<ByteArray?>()
    private val openDisplayName = AtomicReference<String?>()

    private val saveLatch = AtomicReference<CountDownLatch?>()
    private val pendingSaveBytes = AtomicReference<ByteArray?>()
    private val saveSucceeded = AtomicReference<Boolean>(false)

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val cm = connectivityManager ?: return
            val caps = cm.getNetworkCapabilities(network)
            val transport = classifyTransport(caps)
            val metered = cm.isActiveNetworkMetered
            val state = if (lastTransport != TerbaxBridge.TRANSPORT_UNKNOWN && lastTransport != transport) {
                TerbaxBridge.NET_CHANGED
            } else {
                TerbaxBridge.NET_ONLINE
            }
            lastTransport = transport
            TerbaxBridge.nativeOnNetworkChanged(state, transport, metered)
        }

        override fun onLost(network: Network) {
            val cm = connectivityManager
            val stillOnline = cm?.activeNetwork != null
            if (!stillOnline) {
                lastTransport = TerbaxBridge.TRANSPORT_UNKNOWN
                TerbaxBridge.nativeOnNetworkChanged(
                    TerbaxBridge.NET_OFFLINE,
                    TerbaxBridge.TRANSPORT_UNKNOWN,
                    false
                )
            }
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            val cm = connectivityManager ?: return
            val transport = classifyTransport(caps)
            val metered = cm.isActiveNetworkMetered
            if (lastTransport != TerbaxBridge.TRANSPORT_UNKNOWN && lastTransport != transport) {
                lastTransport = transport
                TerbaxBridge.nativeOnNetworkChanged(TerbaxBridge.NET_CHANGED, transport, metered)
            } else {
                lastTransport = transport
                TerbaxBridge.nativeOnNetworkChanged(TerbaxBridge.NET_ONLINE, transport, metered)
            }
        }
    }

    private val screenLockReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> TerbaxBridge.nativeOnScreenLockChanged(true)
                Intent.ACTION_USER_PRESENT -> TerbaxBridge.nativeOnScreenLockChanged(false)
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        registerNetworkMonitoring()
        registerScreenLockReceiver()
        registerKeyboardInsetObserver()
    }

    override fun onDestroy() {
        connectivityManager?.let { cm ->
            runCatching { cm.unregisterNetworkCallback(networkCallback) }
        }
        if (screenReceiverRegistered) {
            runCatching { unregisterReceiver(screenLockReceiver) }
            screenReceiverRegistered = false
        }
        super.onDestroy()
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        val mapped = when {
            level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_CRITICAL ||
                level >= ComponentCallbacks2.TRIM_MEMORY_COMPLETE -> TerbaxBridge.MEM_CRITICAL
            level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_MODERATE ||
                level >= ComponentCallbacks2.TRIM_MEMORY_UI_HIDDEN -> TerbaxBridge.MEM_MODERATE
            else -> TerbaxBridge.MEM_NORMAL
        }
        TerbaxBridge.nativeOnMemoryTrim(mapped)
    }

    // ========================================================================
    // Methods invoked from Rust JNI (`apps/mobile/src/android_bridge.rs`)
    // ========================================================================

    @Suppress("unused")
    fun readClipboardText(): String? {
        val result = AtomicReference<String?>(null)
        val latch = CountDownLatch(1)
        runOnUiThread {
            try {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                val clip = cm?.primaryClip
                if (clip != null && clip.itemCount > 0) {
                    result.set(clip.getItemAt(0).coerceToText(this)?.toString())
                }
            } finally {
                latch.countDown()
            }
        }
        latch.await(2, TimeUnit.SECONDS)
        return result.get()
    }

    @Suppress("unused")
    fun writeClipboardText(text: String) {
        runOnUiThread {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            val clip = ClipData.newPlainText("Terbax", text)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                clip.description.extras = PersistableBundle().apply {
                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                }
            }
            cm?.setPrimaryClip(clip)
        }
    }

    @Suppress("unused")
    fun openDocumentBlocking(mimeType: String): ByteArray? {
        val latch = CountDownLatch(1)
        openBytes.set(null)
        openDisplayName.set(null)
        openLatch.set(latch)

        runOnUiThread {
            val resolvedType = if (mimeType.isBlank()) "*/*" else mimeType
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = resolvedType
                putExtra(Intent.EXTRA_MIME_TYPES, arrayOf(resolvedType, "application/octet-stream", "*/*"))
            }
            startActivityForResult(intent, REQ_OPEN_DOCUMENT)
        }

        latch.await(5, TimeUnit.MINUTES)
        return openBytes.getAndSet(null)
    }

    @Suppress("unused")
    fun lastPickedDisplayName(): String? = openDisplayName.get()

    @Suppress("unused")
    fun saveDocumentBlocking(suggestedName: String, mimeType: String, payload: ByteArray): Boolean {
        val latch = CountDownLatch(1)
        pendingSaveBytes.set(payload)
        saveSucceeded.set(false)
        saveLatch.set(latch)

        runOnUiThread {
            val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = if (mimeType.isBlank()) "application/octet-stream" else mimeType
                putExtra(Intent.EXTRA_TITLE, suggestedName)
            }
            startActivityForResult(intent, REQ_CREATE_DOCUMENT)
        }

        latch.await(5, TimeUnit.MINUTES)
        pendingSaveBytes.set(null)
        return saveSucceeded.get()
    }

    @Suppress("unused")
    fun shareFileBytes(title: String, fileName: String, mimeType: String, payload: ByteArray) {
        runOnUiThread {
            val shareDir = File(cacheDir, "share").apply { mkdirs() }
            // Remove older ephemeral share files before creating the new one.
            shareDir.listFiles()?.forEach { it.delete() }
            val safeName = File(fileName).name.ifBlank { "terbax-backup.sshx" }
            val outFile = File(shareDir, safeName)
            outFile.writeBytes(payload)

            val uri = FileProvider.getUriForFile(
                this,
                "${applicationContext.packageName}.fileprovider",
                outFile
            )
            val sendIntent = Intent(Intent.ACTION_SEND).apply {
                type = if (mimeType.isBlank()) "application/octet-stream" else mimeType
                putExtra(Intent.EXTRA_SUBJECT, title)
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(sendIntent, title))
        }
    }

    @Deprecated("Required for NativeActivity without AppCompat ActivityResultRegistry")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            REQ_OPEN_DOCUMENT -> {
                val uri = if (resultCode == Activity.RESULT_OK) data?.data else null
                if (uri != null) {
                    openDisplayName.set(queryDisplayName(uri))
                    openBytes.set(readUriBytesBounded(uri))
                }
                openLatch.getAndSet(null)?.countDown()
            }
            REQ_CREATE_DOCUMENT -> {
                val uri = if (resultCode == Activity.RESULT_OK) data?.data else null
                val bytes = pendingSaveBytes.get()
                if (uri != null && bytes != null) {
                    runCatching {
                        contentResolver.openOutputStream(uri, "wt")?.use { out ->
                            out.write(bytes)
                            out.flush()
                        }
                        saveSucceeded.set(true)
                    }
                }
                saveLatch.getAndSet(null)?.countDown()
            }
        }
    }

    private fun registerNetworkMonitoring() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        connectivityManager = cm
        runCatching { cm.registerDefaultNetworkCallback(networkCallback) }
    }

    private fun registerScreenLockReceiver() {
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_USER_PRESENT)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(screenLockReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(screenLockReceiver, filter)
        }
        screenReceiverRegistered = true
    }

    private fun registerKeyboardInsetObserver() {
        val decor = window?.decorView ?: return
        ViewCompat.setOnApplyWindowInsetsListener(decor) { view, insets ->
            val density = resources.displayMetrics.density.coerceAtLeast(1f)
            val imeInsets = insets.getInsets(WindowInsetsCompat.Type.ime())
            val navInsets = insets.getInsets(WindowInsetsCompat.Type.navigationBars())
            val imeVisible = insets.isVisible(WindowInsetsCompat.Type.ime())
            TerbaxBridge.nativeOnKeyboardHeight(
                imeVisible,
                imeInsets.bottom / density,
                navInsets.bottom / density
            )
            ViewCompat.onApplyWindowInsets(view, insets)
        }
    }

    private fun classifyTransport(caps: NetworkCapabilities?): Int = when {
        caps == null -> TerbaxBridge.TRANSPORT_UNKNOWN
        caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> TerbaxBridge.TRANSPORT_VPN
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> TerbaxBridge.TRANSPORT_WIFI
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> TerbaxBridge.TRANSPORT_CELLULAR
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> TerbaxBridge.TRANSPORT_ETHERNET
        else -> TerbaxBridge.TRANSPORT_UNKNOWN
    }

    private fun queryDisplayName(uri: Uri): String {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) {
                    val name = c.getString(idx)
                    if (!name.isNullOrBlank()) return name
                }
            }
        }
        return uri.lastPathSegment ?: "backup.sshx"
    }

    private fun readUriBytesBounded(uri: Uri): ByteArray? = runCatching {
        contentResolver.openInputStream(uri)?.use { input ->
            val buf = ByteArray(16 * 1024)
            val out = java.io.ByteArrayOutputStream()
            var total = 0
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                total += n
                if (total > MAX_PICKED_FILE_BYTES) {
                    return null
                }
                out.write(buf, 0, n)
            }
            out.toByteArray()
        }
    }.getOrNull()
}
