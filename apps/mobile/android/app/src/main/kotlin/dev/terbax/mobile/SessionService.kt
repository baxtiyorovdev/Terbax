package dev.terbax.mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat

/**
 * Foreground service that keeps the process, and with it SSH sessions, tunnels and file
 * transfers, alive while the app is in the background. The work itself runs in Rust.
 */
class SessionService : Service() {
    companion object {
        private const val CHANNEL = "sessions"
        private const val NOTIFICATION_ID = 1

        @Volatile
        private var count = 0

        @Volatile
        private var running = false

        /** Must run on the main thread. */
        fun update(context: Context, sessions: Int) {
            count = sessions
            val intent = Intent(context, SessionService::class.java)
            when {
                sessions <= 0 -> context.stopService(intent)
                running -> notificationManager(context)
                    .notify(NOTIFICATION_ID, notification(context))
                else -> try {
                    // Not `startForegroundService`: that crashes the app when the last
                    // session closes before the service has started.
                    context.startService(intent)
                } catch (err: IllegalStateException) {
                    // The app is in the background; `MainActivity.onResume` tries again.
                    Log.w("Terbax", "Cannot start the session service", err)
                }
            }
        }

        private fun notificationManager(context: Context): NotificationManager =
            context.getSystemService(NotificationManager::class.java)

        private fun notification(context: Context): Notification {
            val open = PendingIntent.getActivity(
                context,
                0,
                Intent(context, MainActivity::class.java)
                    .setAction(Intent.ACTION_MAIN)
                    .addCategory(Intent.CATEGORY_LAUNCHER),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val shown = count.coerceAtLeast(1)
            return NotificationCompat.Builder(context, CHANNEL)
                .setSmallIcon(R.drawable.ic_notification)
                .setColor(context.getColor(R.color.brand))
                .setContentTitle(
                    context.resources.getQuantityString(R.plurals.active_sessions, shown, shown)
                )
                .setContentText(context.getString(R.string.active_sessions_hint))
                .setContentIntent(open)
                .setCategory(NotificationCompat.CATEGORY_SERVICE)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .build()
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        val channel = NotificationChannel(
            CHANNEL,
            getString(R.string.sessions_channel),
            NotificationManager.IMPORTANCE_LOW
        ).apply { setShowBadge(false) }
        notificationManager(this).createNotificationChannel(channel)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        try {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification(this), type)
            running = true
        } catch (err: IllegalStateException) {
            Log.w("Terbax", "Cannot keep sessions in the background", err)
            stopSelf()
        }
        // Sessions do not survive the process, so there is nothing to restart for.
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        running = false
        super.onDestroy()
    }
}
