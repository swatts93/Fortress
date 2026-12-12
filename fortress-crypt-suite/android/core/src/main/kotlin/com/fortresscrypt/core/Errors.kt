//
//  Fortress Crypt — 6-layer cascade encryption system
//  Copyright (C) 2025 Steve Watts, The Lion's Kingdom IT Solutions, LLC
//  SPDX-License-Identifier: AGPL-3.0-or-later
//

package com.fortresscrypt.core

/** Every failure the core can report. Messages are safe to show to the user. */
sealed class FortressException(message: String, cause: Throwable? = null) : Exception(message, cause) {

    /** Not a Fortress file, unsupported version, or a structurally invalid header/chunk. */
    class InvalidFile(detail: String, cause: Throwable? = null) :
        FortressException("Not a valid Fortress file: $detail", cause)

    /** KDF parameters that don't match one of the four official security levels. */
    class UnsupportedParameters(detail: String) :
        FortressException("Unsupported encryption parameters: $detail")

    class WrongPassword : FortressException("Wrong password.")

    /** An authentication tag (header HMAC, chunk AEAD/HMAC, or footer chain) failed. */
    class Tampered(detail: String) :
        FortressException("Integrity check failed ($detail). The file is corrupted or was modified.")

    /** The real password was correct, but the file requires trap codes that weren't supplied. Nothing was changed. */
    class TrapCodesRequired(val count: Int) :
        FortressException("This file requires $count trap code(s).")

    /**
     * A trap code was wrong. If [destroyed] is true the header has been overwritten and the
     * file is permanently unrecoverable. It is false only when the file could not be written to.
     */
    class TrapTriggered(val destroyed: Boolean) : FortressException(
        if (destroyed) "Incorrect trap code. The file has been permanently destroyed."
        else "Incorrect trap code. Access denied."
    )

    /** The file uses post-quantum hybrid mode and no ML-KEM-1024 secret key was given. */
    class PostQuantumKeyRequired :
        FortressException("This file was encrypted for a post-quantum key. Select your ML-KEM-1024 secret key.")

    class InvalidKey(detail: String) : FortressException("Invalid key: $detail")

    /** The device can't provide the memory this file's security level needs. */
    class InsufficientMemory(val requiredBytes: Long, val availableBytes: Long) :
        FortressException("Not enough free memory for this security level.")
}
