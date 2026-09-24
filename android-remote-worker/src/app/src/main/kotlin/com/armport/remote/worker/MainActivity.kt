package com.armport.remote.worker

import android.app.Activity
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast

class MainActivity : Activity() {
    private lateinit var statusView: TextView
    private lateinit var interfaceSpinner: Spinner
    private lateinit var choices: List<NetworkInterfaceChoice>
    private val handler = Handler(Looper.getMainLooper())
    private val refresh = object : Runnable {
        override fun run() {
            if (::statusView.isInitialized) statusView.text = (application as RemoteWorkerApplication).statusText()
            handler.postDelayed(this, 1000L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val application = application as RemoteWorkerApplication
        WorkerService.start(this)
        statusView = TextView(this).apply {
            textSize = 16f
            setPadding(32, 48, 32, 48)
            text = application.statusText()
        }
        interfaceSpinner = Spinner(this)
        val applyButton = Button(this).apply {
            text = "Apply network interface"
            setOnClickListener {
                val selected = choices[interfaceSpinner.selectedItemPosition]
                isEnabled = false
                Thread {
                    val applied = application.configureInterface(selected.interfaceName)
                    runOnUiThread {
                        if (!applied) Toast.makeText(this@MainActivity, "Interface unavailable", Toast.LENGTH_LONG).show()
                        refreshInterfaceChoices()
                        statusView.text = application.statusText()
                        isEnabled = true
                    }
                }.start()
            }
        }
        refreshInterfaceChoices()
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.TOP
            setPadding(24, 24, 24, 24)
            addView(statusView, LinearLayout.LayoutParams(-1, 0, 1f))
            addView(TextView(this@MainActivity).apply { text = "Listen on a private IPv4 interface:" })
            addView(interfaceSpinner)
            addView(applyButton)
        }
        setContentView(layout)
    }

    override fun onResume() {
        super.onResume()
        handler.post(refresh)
    }

    override fun onPause() {
        handler.removeCallbacks(refresh)
        super.onPause()
    }

    private fun refreshInterfaceChoices() {
        val application = application as RemoteWorkerApplication
        choices = availableNetworkInterfaceChoices()
        interfaceSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_item,
            choices.map { it.label },
        ).also { it.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item) }
        val selected = choices.indexOfFirst { it.interfaceName == application.selectedInterfaceName() }
        interfaceSpinner.setSelection(if (selected >= 0) selected else 0)
    }
}
