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

package com.fortresscrypt.app.data

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import androidx.core.content.FileProvider
import com.fortresscrypt.core.DestructiveAccess
import java.io.File
import java.io.FileNotFoundException
import java.util.UUID

/** A document the user picked or shared with us. */
class PickedFile(val uri: Uri, val name: String, val size: Long, val mime: String?)

/** Helpers for reading/writing through the Storage Access Framework and sharing via FileProvider. */
object ContentIO {

    fun describe(cr: ContentResolver, uri: Uri): PickedFile {
        var name: String? = null
        var size = -1L
        try {
            cr.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val si = c.getColumnIndex(OpenableColumns.SIZE)
                    if (ni >= 0 && !c.isNull(ni)) name = c.getString(ni)
                    if (si >= 0 && !c.isNull(si)) size = c.getLong(si)
                }
            }
        } catch (e: RuntimeException) {
            // Some providers don't support these columns; fall back to the URI.
        }
        val mime = runCatching { cr.getType(uri) }.getOrNull()
        return PickedFile(uri, safeName(name ?: uri.lastPathSegment ?: "file"), size, mime)
    }

    fun openInput(cr: ContentResolver, uri: Uri) =
        cr.openInputStream(uri) ?: throw FileNotFoundException("Couldn't open the selected file")

    /**
     * Writable access for the trap/duress routines. Returns null when the provider only granted
     * read access (e.g. some file managers and cloud drives), in which case nothing is destroyed.
     */
    fun destructiveAccess(cr: ContentResolver, uri: Uri) = DestructiveAccess {
        val pfd = runCatching { cr.openFileDescriptor(uri, "rw") }.getOrNull() ?: return@DestructiveAccess null
        ParcelFileDescriptor.AutoCloseOutputStream(pfd).channel
    }

    fun copyToUri(cr: ContentResolver, source: File, target: Uri) {
        // "wt" truncates; a few providers reject it, and a freshly created document is empty anyway.
        val out = runCatching { cr.openOutputStream(target, "wt") }.getOrNull()
            ?: cr.openOutputStream(target, "w")
            ?: throw FileNotFoundException("Couldn't write to the chosen location")
        out.use { o -> source.inputStream().use { it.copyTo(o, 1 shl 16) } }
    }

    /** Keep only a plain file name: no path separators, control characters or leading dots. */
    fun safeName(raw: String): String {
        val cleaned = raw.substringAfterLast('/').substringAfterLast('\\')
            .filter { it >= ' ' && it != '\u007f' }
            .trim().trimStart('.')
            .take(200)
        return cleaned.ifEmpty { "file" }
    }

    fun mimeFor(name: String): String {
        val ext = name.substringAfterLast('.', "").lowercase()
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
    }

    /** Name for the decrypted copy of "report.pdf.fortress" → "report.pdf". */
    fun decryptedName(encryptedName: String): String {
        val n = if (encryptedName.endsWith(".fortress", ignoreCase = true)) encryptedName.dropLast(9) else "$encryptedName.decrypted"
        return safeName(n)
    }

    // ── app cache areas exposed through FileProvider (see res/xml/file_paths.xml) ──

    /** Decrypted plaintext lives here only while the vault is unlocked. */
    fun openDir(context: Context) = File(context.cacheDir, "open")

    /** Encrypted output waiting to be saved or shared. */
    fun outDir(context: Context) = File(context.cacheDir, "out")

    /** A fresh file `<area>/<random>/<name>`, keeping the original name for viewers and share targets. */
    fun newCacheFile(area: File, name: String): File {
        val d = File(area, UUID.randomUUID().toString()).apply { mkdirs() }
        return File(d, safeName(name))
    }

    fun clearCache(context: Context) {
        openDir(context).deleteRecursively()
        outDir(context).deleteRecursively()
    }

    fun shareUri(context: Context, file: File): Uri =
        FileProvider.getUriForFile(context, context.packageName + ".files", file)
}
