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

import android.app.ActivityManager
import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import android.os.Looper
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import com.fortresscrypt.app.data.PickedFile
import com.fortresscrypt.app.platform.AndroidCrypto
import com.fortresscrypt.app.ui.AppViewModel
import com.fortresscrypt.app.ui.Phase
import com.fortresscrypt.app.ui.Tab
import com.fortresscrypt.core.CryptoPlatform
import com.fortresscrypt.core.FortressMessage
import com.fortresscrypt.core.SecurityLevel
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File
import java.io.FileOutputStream

/**
 * Drives the real app (Compose UI + view model + vault storage + crypto core) end to end on the
 * JVM. Differences from a device: pure-Java Argon2 instead of libargon2, and no Keystore/biometrics.
 *
 * Phone screenshots for the store listing are written when FORTRESS_SCREENSHOTS is set.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h640dp-xxhdpi") // 1080 x 1920 px, Play's recommended 9:16 size
@OptIn(ExperimentalTestApi::class)
class AppFlowTest {

    @get:Rule val compose = createEmptyComposeRule()

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val samples = File(context.filesDir, "samples").apply { mkdirs() }
    private lateinit var scenario: ActivityScenario<MainActivity>
    private lateinit var vm: AppViewModel

    @Before fun setUp() {
        AndroidCrypto.platformForTests = CryptoPlatform.Jvm
        // An 8 GB phone with 4 GB free, so the level pickers show what a typical device sees.
        val am = context.getSystemService(ActivityManager::class.java)
        shadowOf(am).setMemoryInfo(ActivityManager.MemoryInfo().apply {
            totalMem = 8L shl 30
            availMem = 4L shl 30
        })
        scenario = ActivityScenario.launch(MainActivity::class.java)
        scenario.onActivity { vm = ViewModelProvider(it)[AppViewModel::class.java] }
        vm.updateBlockScreenshots(false)
    }

    @After fun tearDown() {
        scenario.close()
        AndroidCrypto.platformForTests = null
    }

    /** Wait for the running operation to finish; fail with the app's own error text if it reported one. */
    private fun waitIdle(timeoutMs: Long = 90_000, what: String = "operation", expectError: Boolean = false, condition: () -> Boolean = { true }) {
        try {
            compose.waitUntil(what, timeoutMs) {
                // Results come back to the main thread; let Robolectric's paused looper run them.
                shadowOf(Looper.getMainLooper()).idle()
                vm.busy == null && (condition() || vm.notice != null)
            }
        } catch (e: Throwable) {
            val workers = Thread.getAllStackTraces().filterKeys { it.name.startsWith("DefaultDispatcher") }
                .entries.joinToString("\n") { (t, st) -> "${t.name} ${t.state}\n  " + st.take(12).joinToString("\n  ") }
            throw AssertionError(
                "$what timed out: phase=${vm.phase} busy=${vm.busy?.title} stage=${vm.busy?.stage?.value} " +
                    "fraction=${vm.busy?.fraction?.value} notice=${vm.notice?.text}\n$workers", e,
            )
        }
        compose.waitForIdle()
        if (!expectError) vm.notice?.let { throw AssertionError("$what failed: ${it.title}: ${it.text}") }
    }

    private fun sample(name: String, bytes: ByteArray): PickedFile {
        val f = File(samples, name).apply { writeBytes(bytes) }
        return PickedFile(Uri.fromFile(f), name, f.length(), null)
    }

    private fun screenshot(name: String) {
        val dir = System.getProperty("fortress.screenshots") ?: return
        compose.waitForIdle()
        val bmp = compose.onRoot().captureToImage().asAndroidBitmap()
        File(dir).mkdirs()
        FileOutputStream(File(dir, "$name.png")).use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test fun fullFlow() {
        // ── First run: create the vault through the real setup screen ──
        compose.onNodeWithText("Create a master password").assertExists()
        compose.onNodeWithText("Master password").performTextInput("correct horse battery staple")
        compose.onNodeWithText("Confirm master password").performTextInput("correct horse battery staple")
        screenshot("01-setup")
        compose.onNodeWithText("Key strength: High").performScrollTo().performClick() // recommended for 8 GB
        compose.onNodeWithText("Standard").performScrollTo().performClick()          // keep the JVM test fast
        compose.onNode(isToggleable()).performScrollTo().performClick()
        compose.onNodeWithText("Create vault").performScrollTo().performClick()
        waitIdle(what = "vault creation") { vm.phase == Phase.UNLOCKED }
        assertNull(vm.notice?.text, vm.notice?.text)

        // ── Vault: add files, then open one and compare bytes ──
        val files = listOf(
            sample("Passport scan.pdf", ByteArray(180_000) { (it * 31).toByte() }),
            sample("Tax return 2025.pdf", ByteArray(420_000) { (it * 7).toByte() }),
            sample("Family photos.zip", ByteArray(2_400_000) { (it xor 0x5a).toByte() }),
            sample("Recovery codes.txt", "1. 4f9a-22c1\n2. 81be-7d03\n".toByteArray()),
        )
        vm.addToVault(files)
        waitIdle(what = "adding files") { vm.items.size == 4 }
        assertNull(vm.notice?.text, vm.notice?.text)
        screenshot("02-vault")

        var opened: File? = null
        vm.decryptItem(vm.items.first { it.name == "Family photos.zip" }) { opened = it }
        waitIdle(what = "decrypting an item") { opened != null }
        assertArrayEquals(File(samples, "Family photos.zip").readBytes(), opened!!.readBytes())

        // ── Files: encrypt with a trap code, then decrypt the result ──
        compose.onNodeWithText("Files").performClick()
        compose.waitForIdle()
        screenshot("03-files")

        val report = sample("Board minutes.docx", ByteArray(1_500_000) { (it % 251).toByte() })
        vm.lockSource = report
        compose.waitForIdle()
        compose.onNodeWithText("Advanced protection").performScrollTo().performClick()
        compose.waitForIdle()
        screenshot("04-encrypt")
        vm.lockFile(report, "file password", SecurityLevel.STANDARD, listOf("7391"), null, null, null)
        waitIdle(what = "encrypting a file") { vm.output != null }
        val encrypted = File(samples, "Board minutes.docx.fortress")
        vm.output!!.file.copyTo(encrypted, overwrite = true)
        vm.dismissOutput()

        vm.selectForUnlock(PickedFile(Uri.fromFile(encrypted), encrypted.name, encrypted.length(), null))
        waitIdle(what = "reading the header") { vm.unlockTarget != null }
        assertEquals(1, vm.unlockTarget!!.trapCount)
        screenshot("05-decrypt")
        vm.unlockFile(vm.unlockTarget!!, "file password", listOf("7391"), null)
        waitIdle(what = "decrypting a file") { vm.output != null }
        assertArrayEquals(File(samples, "Board minutes.docx").readBytes(), vm.output!!.file.readBytes())
        assertEquals("Board minutes.docx", vm.output!!.name)
        vm.dismissOutput()

        // ── Messages through the real screen ──
        compose.onNodeWithText("Messages").performClick()
        compose.waitForIdle()
        compose.onNodeWithText("Message").performTextInput("Meet at the north gate at 7. Bring the blue folder.")
        compose.onNodeWithText("Password").performTextInput("tangerine-42")
        compose.onNodeWithText("Confirm password").performTextInput("tangerine-42")
        screenshot("06-message")
        compose.onNodeWithText("Encrypt message").performScrollTo().performClick()
        waitIdle(what = "encrypting a message") { vm.messageResult != null }
        val token = vm.messageResult!!
        assertTrue(token.startsWith("FORTRESS:"))
        assertEquals("Meet at the north gate at 7. Bring the blue folder.", FortressMessage.decrypt(token, "tangerine-42", CryptoPlatform.Jvm))

        // ── Keys and settings ──
        vm.generateKey("My phone")
        waitIdle(what = "generating a key") { vm.keys.size == 1 }
        assertTrue(vm.keys.single().hasSecret)
        vm.tab = Tab.SETTINGS
        compose.waitForIdle()
        screenshot("07-settings")

        // ── Lock, reject a wrong password, unlock, and find everything still there ──
        vm.lock()
        compose.waitForIdle()
        assertEquals(Phase.LOCKED, vm.phase)
        assertTrue(vm.items.isEmpty())
        assertTrue(File(context.cacheDir, "open").listFiles().isNullOrEmpty())
        screenshot("08-locked")

        compose.onNodeWithText("Master password").performTextInput("wrong password")
        compose.onNodeWithText("Unlock").performClick()
        waitIdle(what = "rejecting a wrong password", expectError = true)
        assertEquals("Couldn't unlock", vm.notice?.title)
        assertEquals(Phase.LOCKED, vm.phase)
        vm.notice = null

        vm.unlock("correct horse battery staple")
        waitIdle(what = "unlocking") { vm.phase == Phase.UNLOCKED }
        assertEquals(4, vm.items.size)
        assertEquals(1, vm.keys.size)
        assertNotNull(vm.keys.single().secretKey)
        assertEquals(2_400_000L, vm.items.first { it.name == "Family photos.zip" }.size)
    }
}
