package com.tinymagiq.watch

import android.app.Activity
import android.os.Bundle
import android.widget.ScrollView
import android.widget.TextView

// Companion structure only: no automatic collection or server pairing is implemented.
class GuidedWatchActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(ScrollView(this).apply {
            addView(TextView(this@GuidedWatchActivity).apply {
                textSize = 16f
                setPadding(32, 45, 32, 45)
                text = "Security Check\n\nUse the company website on your phone or computer.\n\n1. Register this watch with its exact model.\n2. Follow the screen-lock and update instructions.\n3. Submit the required evidence.\n\nThis companion does not read security settings or submit automatic results."
            })
        })
    }
}
