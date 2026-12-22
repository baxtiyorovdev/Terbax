package dev.terbax.mobile

import android.Manifest
import android.app.Activity
import android.app.NativeActivity
import android.content.ActivityNotFoundException
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentCallbacks2
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import androidx.core.content.FileProvider
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import java.io.File
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock

/**
 * Android NativeActivity subclass hosting the Slint Rust library (`libterbax_mobile.so`).
 *
 * Responsibilities:
 * - System pickers for documents, files and folders ([DocumentFiles] copies the contents)
 * - Share Sheet, the public Downloads folder and package installation
 * - System Clipboard (`ClipboardManager`)
 * - Network reachability, screen lock and memory pressure events
 * - Soft keyboard (IME) insets, the Back gesture and documents opened by other apps
 * - The notification that keeps SSH sessions alive in the background ([SessionService])
 *
 * Sensitive SSH keys are NEVER stored in plain SharedPreferences; Rust delegates
 * key material directly to Android Keystore via `platform::AndroidKeystoreStore`.
 */
class MainActivity : NativeActivity() {
    companion object {
        private const val REQ_NOTIFICATIONS = 1000
        private const val REQ_FIRST_PICKER = 1001
        private const val APK_MIME = "application/vnd.android.package-archive"

        init {
            System.loadLibrary("terbax_mobile")
        }
    }

    private var connectivityManager: ConnectivityManager? = null
    private var lastTransport: Int = TerbaxBridge.TRANSPORT_UNKNOWN
    private var screenReceiverRegistered = false

    private val files by lazy { DocumentFiles(this) }

    /** Answer of the system picker that a native thread is waiting for. */
    private class PickerRequest(val code: Int) {
        val answered = CountDownLatch(1)

        @Volatile
        var data: Intent? = null
    }

    private val pickerLock = ReentrantLock()
    private val picker = AtomicReference<PickerRequest?>()
    private var nextPickerCode = REQ_FIRST_PICKER

    /** Document that another app opened in Terbax and Rust has not read yet. */
    private val openedDocument = AtomicReference<Uri?>()

    @Volatile
    private var activeSessions = 0
    private var askedForNotifications = false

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
        // Before the native thread starts and asks for the document. A recreated activity
        // gets its old intent again, which has already been handled.
        if (savedInstanceState == null) {
            rememberOpenedDocument(intent)
        }
        super.onCreate(savedInstanceState)

        registerNetworkMonitoring()
        registerScreenLockReceiver()
        registerKeyboardInsetObserver()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (rememberOpenedDocument(intent)) {
            TerbaxBridge.nativeOnDocumentOpened()
        }
    }

    private fun rememberOpenedDocument(intent: Intent?): Boolean {
        val uri = intent?.data
        if (intent?.action != Intent.ACTION_VIEW || uri == null) return false
        if (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return false
        openedDocument.set(uri)
        return true
    }

    override fun onResume() {
        super.onResume()
        // Android refuses to start a service from the background, so try again now.
        if (activeSessions > 0) {
            SessionService.update(this, activeSessions)
        }
    }

    @Deprecated("NativeActivity has no OnBackPressedDispatcher")
    override fun onBackPressed() {
        // Rust closes a sheet or page, or asks to move the app to the background.
        TerbaxBridge.nativeOnBackPressed()
    }

    override fun onDestroy() {
        // NativeActivity waits for the native thread, which may wait for this answer.
        picker.get()?.answered?.countDown()
        SessionService.update(this, 0)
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
        // The levels are not ordered by severity: 5–15 are for a running app, 20 only means
        // that the UI was hidden, and 40–80 are for an app in the background.
        val mapped = when (level) {
            ComponentCallbacks2.TRIM_MEMORY_RUNNING_CRITICAL,
            ComponentCallbacks2.TRIM_MEMORY_COMPLETE -> TerbaxBridge.MEM_CRITICAL
            ComponentCallbacks2.TRIM_MEMORY_UI_HIDDEN -> return
            else -> TerbaxBridge.MEM_MODERATE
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
    fun openDocumentBlocking(): PickedFile? {
        val uri = pick(openIntent())?.data ?: return null
        return files.read(uri)
    }

    /** Returns the name of the saved document, or `null` if the user cancelled. */
    @Suppress("unused")
    fun saveDocumentBlocking(suggestedName: String, mimeType: String, payload: ByteArray): String? {
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = mimeType.ifBlank { DocumentFiles.DEFAULT_MIME }
            putExtra(Intent.EXTRA_TITLE, suggestedName)
        }
        val uri = pick(intent)?.data ?: return null
        return files.write(uri, payload)
    }

    /** Copies the picked files into [staging] and returns their paths, one per line. */
    @Suppress("unused")
    fun pickFilesBlocking(staging: String): String? {
        val intent = openIntent().putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
        val result = pick(intent) ?: return null
        val clip = result.clipData
        val uris = if (clip != null) {
            (0 until clip.itemCount).mapNotNull { clip.getItemAt(it).uri }
        } else {
            listOfNotNull(result.data)
        }
        return files.copyFiles(uris, File(staging)).joinToString("\n") { it.path }
    }

    /** Copies the picked folder into [staging] and returns its path. */
    @Suppress("unused")
    fun pickFolderBlocking(staging: String): String? {
        val tree = pick(Intent(Intent.ACTION_OPEN_DOCUMENT_TREE))?.data ?: return null
        return files.copyFolder(tree, File(staging)).path
    }

    /** Copies a file or folder to the public Downloads folder and returns its name there. */
    @Suppress("unused")
    fun saveToDownloads(path: String): String = files.saveToDownloads(File(path))

    @Suppress("unused")
    fun installPackage(path: String) {
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(shareableUri(File(path)), APK_MIME)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        startActivity(intent)
    }

    @Suppress("unused")
    fun openUrl(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (_: ActivityNotFoundException) {
            throw IOException("There is no browser to open $url")
        }
    }

    @Suppress("unused")
    fun moveToBackground() {
        runOnUiThread { moveTaskToBack(true) }
    }

    /** Document that another app opened in Terbax; each one is returned once. */
    @Suppress("unused")
    fun takeOpenedDocument(): PickedFile? = openedDocument.getAndSet(null)?.let(files::read)

    /** Shows how many sessions run in the background; `0` removes the notification. */
    @Suppress("unused")
    fun setActiveSessions(count: Int) {
        activeSessions = count
        runOnUiThread {
            if (count > 0) askForNotifications()
            SessionService.update(this, activeSessions)
        }
    }

    private fun askForNotifications() {
        val permission = Manifest.permission.POST_NOTIFICATIONS
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || askedForNotifications) return
        askedForNotifications = true
        if (checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(permission), REQ_NOTIFICATIONS)
        }
    }

    private fun openIntent() = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
        addCategory(Intent.CATEGORY_OPENABLE)
        type = "*/*"
    }

    /**
     * Shows a system picker and waits for its answer; `null` if the user cancelled.
     * Must not run on the main thread or on the native UI thread.
     */
    private fun pick(intent: Intent): Intent? {
        // A second tap while a picker is opening must not queue another one.
        if (!pickerLock.tryLock()) return null
        try {
            val request = PickerRequest(nextPickerCode++)
            picker.set(request)
            var failure: Exception? = null
            runOnUiThread {
                try {
                    if (isDestroyed) {
                        request.answered.countDown()
                    } else {
                        startActivityForResult(intent, request.code)
                    }
                } catch (err: ActivityNotFoundException) {
                    failure = err
                    request.answered.countDown()
                }
            }
            request.answered.await()
            failure?.let { throw IOException("This device has no file picker", it) }
            return request.data
        } finally {
            picker.set(null)
            pickerLock.unlock()
        }
    }

    private fun shareableUri(file: File): Uri =
        FileProvider.getUriForFile(this, "$packageName.fileprovider", file)

    @Suppress("unused")
    fun shareFileBytes(title: String, fileName: String, mimeType: String, payload: ByteArray) {
        runOnUiThread {
            val shareDir = File(cacheDir, "share").apply { mkdirs() }
            // Remove older ephemeral share files before creating the new one.
            shareDir.listFiles()?.forEach { it.delete() }
            val safeName = File(fileName).name.ifBlank { "terbax-backup.sshx" }
            val outFile = File(shareDir, safeName)
            outFile.writeBytes(payload)

            val uri = shareableUri(outFile)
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
        val request = picker.get()?.takeIf { it.code == requestCode } ?: return
        if (resultCode == Activity.RESULT_OK) {
            request.data = data
        }
        request.answered.countDown()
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
}
