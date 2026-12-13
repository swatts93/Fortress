//
//  Fortress Crypt — 6-layer cascade encryption system
//  Copyright (C) 2026 Steve Watts, The Lion's Kingdom IT Solutions, LLC
//
//  This program is free software: you can redistribute it and/or modify
//  it under the terms of the GNU Affero General Public License as published
//  by the Free Software Foundation, either version 3 of the License, or
//  (at your option) any later version.
//
//  This program is distributed in the hope that it will be useful,
//  but WITHOUT ANY WARRANTY; without even the implied warranty of
//  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//  GNU Affero General Public License for more details.
//
//  You should have received a copy of the GNU Affero General Public License
//  along with this program.  If not, see <https://www.gnu.org/licenses/>.
//
//  For commercial licensing without the AGPL's copyleft obligations,
//  contact the Maintainer (see README).
//

package com.fortresscrypt.app

import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.LaunchedEffect
import androidx.core.content.IntentCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import com.fortresscrypt.app.data.ContentIO
import com.fortresscrypt.app.ui.AppViewModel
import com.fortresscrypt.app.ui.FortressApp
import com.fortresscrypt.app.ui.Inbound

/** FragmentActivity (not plain ComponentActivity) because BiometricPrompt needs one. */
class MainActivity : FragmentActivity() {
    private val vm: AppViewModel by viewModels()

    private val appLifecycle = object : DefaultLifecycleObserver {
        override fun onStart(owner: LifecycleOwner) = vm.onAppForeground()
        override fun onStop(owner: LifecycleOwner) = vm.onAppBackground()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        applySecure(vm.blockScreenshots)
        ProcessLifecycleOwner.get().lifecycle.addObserver(appLifecycle)
        setContent {
            LaunchedEffect(vm.blockScreenshots) { applySecure(vm.blockScreenshots) }
            FortressApp(vm)
        }
        if (savedInstanceState == null) handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    override fun onDestroy() {
        ProcessLifecycleOwner.get().lifecycle.removeObserver(appLifecycle)
        super.onDestroy()
    }

    private fun applySecure(on: Boolean) {
        if (on) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) setRecentsScreenshotEnabled(!on)
    }

    /** Only content:// URIs from other apps; never our own FileProvider (it serves decrypted plaintext). */
    private fun acceptable(uri: Uri?): Boolean =
        uri != null && uri.scheme == ContentResolver.SCHEME_CONTENT && uri.authority != "$packageName.files"

    private fun handleIntent(intent: Intent?) {
        intent ?: return
        val inbound: Inbound? = runCatching {
            when (intent.action) {
                Intent.ACTION_VIEW -> intent.data?.takeIf(::acceptable)?.let { Inbound.View(ContentIO.describe(contentResolver, it)) }
                Intent.ACTION_SEND -> {
                    val stream = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
                    when {
                        stream != null -> stream.takeIf(::acceptable)?.let { Inbound.Files(listOf(ContentIO.describe(contentResolver, it))) }
                        else -> intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()
                            ?.takeIf { it.isNotBlank() && it.length <= MAX_SHARED_TEXT }
                            ?.let { Inbound.Text(it) }
                    }
                }
                Intent.ACTION_SEND_MULTIPLE -> {
                    val uris = IntentCompat.getParcelableArrayListExtra(intent, Intent.EXTRA_STREAM, Uri::class.java).orEmpty()
                    uris.filter(::acceptable).take(MAX_SHARED_FILES).map { ContentIO.describe(contentResolver, it) }
                        .takeIf { it.isNotEmpty() }?.let { Inbound.Files(it) }
                }
                else -> null
            }
        }.getOrNull()
        inbound?.let(vm::receive)
    }

    private companion object {
        const val MAX_SHARED_TEXT = 2_000_000
        const val MAX_SHARED_FILES = 100
    }
}
