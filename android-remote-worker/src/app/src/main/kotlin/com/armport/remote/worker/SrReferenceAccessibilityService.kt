package com.armport.remote.worker

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
import android.content.ComponentName
import android.content.Context
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.os.Handler
import android.os.Looper
import android.os.Build
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityManager
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class SrReferenceAccessibilityService : AccessibilityService() {
    override fun onServiceConnected() {
        instance = this
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) = Unit

    override fun onInterrupt() = Unit

    override fun onDestroy() {
        if (instance === this) instance = null
        super.onDestroy()
    }

    companion object {
        @Volatile
        private var instance: SrReferenceAccessibilityService? = null

        fun isReady(): Boolean = instance != null

        /**
         * Android can leave an enabled accessibility service unbound after the
         * worker process is recreated. Refresh the binding before reporting
         * readiness so the control endpoint does not remain stale forever.
         */
        fun refresh(context: Context): Boolean {
            if (instance != null) return true
            val manager = context.getSystemService(AccessibilityManager::class.java) ?: return false
            val component = ComponentName(context, SrReferenceAccessibilityService::class.java)
            val enabled = runCatching {
                manager.isEnabled && manager.getEnabledAccessibilityServiceList(
                    AccessibilityServiceInfo.FEEDBACK_ALL_MASK,
                ).any { info: AccessibilityServiceInfo ->
                    val service = info.resolveInfo?.serviceInfo
                    service?.packageName == component.packageName &&
                        service.name == component.className
                }
            }.getOrDefault(false)
            if (enabled && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                runCatching {
                    AccessibilityService::class.java
                        .getMethod("requestRebind", ComponentName::class.java)
                        .invoke(null, component)
                }
            }
            return instance != null
        }

        fun tap(x: Int, y: Int, durationMs: Long = 50L): Boolean = gesture(
            Path().apply { moveTo(x.toFloat(), y.toFloat()) }, durationMs,
        )

        fun swipe(x1: Int, y1: Int, x2: Int, y2: Int, durationMs: Long): Boolean = gesture(
            Path().apply {
                moveTo(x1.toFloat(), y1.toFloat())
                lineTo(x2.toFloat(), y2.toFloat())
            }, durationMs,
        )

        fun globalAction(action: Int): Boolean {
            val service = instance ?: return false
            val latch = CountDownLatch(1)
            var accepted = false
            Handler(Looper.getMainLooper()).post {
                accepted = service.performGlobalAction(action)
                latch.countDown()
            }
            return latch.await(5L, TimeUnit.SECONDS) && accepted
        }

        private fun gesture(path: Path, durationMs: Long): Boolean {
            val service = instance ?: return false
            if (durationMs !in 1L..60_000L) return false
            val description = GestureDescription.Builder()
                .addStroke(GestureDescription.StrokeDescription(path, 0L, durationMs))
                .build()
            val latch = CountDownLatch(1)
            var completed = false
            Handler(Looper.getMainLooper()).post {
                val accepted = service.dispatchGesture(
                    description,
                    object : GestureResultCallback() {
                        override fun onCompleted(gestureDescription: GestureDescription?) {
                            completed = true
                            latch.countDown()
                        }

                        override fun onCancelled(gestureDescription: GestureDescription?) {
                            latch.countDown()
                        }
                    },
                    null,
                )
                if (!accepted) latch.countDown()
            }
            return latch.await(durationMs + 5_000L, TimeUnit.MILLISECONDS) && completed
        }
    }
}
