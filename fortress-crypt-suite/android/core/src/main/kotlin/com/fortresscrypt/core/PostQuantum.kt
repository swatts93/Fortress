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

package com.fortresscrypt.core

import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import java.security.SecureRandom
import java.util.Base64

/**
 * ML-KEM-1024 (NIST FIPS 203) for hybrid mode, byte-compatible with the Python reference
 * (`pqcrypto.kem.ml_kem_1024`): 1568-byte public keys and ciphertexts, 3168-byte secret keys.
 */
object PostQuantum {
    const val ALGORITHM = "ML-KEM-1024"
    const val PUBLIC_KEY_SIZE = 1568
    const val SECRET_KEY_SIZE = 3168
    const val CIPHERTEXT_SIZE = 1568
    const val SHARED_SECRET_SIZE = 32

    private val params = MLKEMParameters.ml_kem_1024

    class KeyPair(val publicKey: ByteArray, val secretKey: ByteArray)

    fun generateKeyPair(): KeyPair {
        val gen = MLKEMKeyPairGenerator()
        gen.init(MLKEMKeyGenerationParameters(SecureRandom(), params))
        val kp = gen.generateKeyPair()
        val pub = (kp.public as MLKEMPublicKeyParameters).encoded
        // Python/pqcrypto store the 3168-byte expanded FIPS 203 decapsulation key, not the 64-byte seed.
        val sec = (kp.private as MLKEMPrivateKeyParameters).withPreferredFormat(MLKEMPrivateKeyParameters.EXPANDED_KEY).encoded
        check(pub.size == PUBLIC_KEY_SIZE && sec.size == SECRET_KEY_SIZE) { "unexpected ML-KEM key encoding" }
        return KeyPair(pub, sec)
    }

    /** Returns (ciphertext, sharedSecret). */
    fun encapsulate(publicKey: ByteArray): Pair<ByteArray, ByteArray> {
        if (publicKey.size != PUBLIC_KEY_SIZE) throw FortressException.InvalidKey("ML-KEM-1024 public key must be $PUBLIC_KEY_SIZE bytes")
        val pk = try { MLKEMPublicKeyParameters(params, publicKey) } catch (e: Exception) {
            throw FortressException.InvalidKey("malformed ML-KEM-1024 public key")
        }
        val enc = MLKEMGenerator(SecureRandom()).generateEncapsulated(pk)
        return enc.encapsulation to enc.secret
    }

    fun decapsulate(secretKey: ByteArray, ciphertext: ByteArray): ByteArray {
        if (secretKey.size != SECRET_KEY_SIZE) throw FortressException.InvalidKey("ML-KEM-1024 secret key must be $SECRET_KEY_SIZE bytes")
        val sk = try { MLKEMPrivateKeyParameters(params, secretKey) } catch (e: Exception) {
            throw FortressException.InvalidKey("malformed ML-KEM-1024 secret key")
        }
        return MLKEMExtractor(sk).extractSecret(ciphertext)
    }

    // ── Key files: same JSON shape as `pq.py::save_keypair` ─────────────

    enum class KeyType(val json: String) { PUBLIC("public"), SECRET("secret") }

    class KeyFile(val type: KeyType, val key: ByteArray)

    fun encodeKeyFile(type: KeyType, key: ByteArray): String {
        val b64 = Base64.getEncoder().encodeToString(key)
        val warning = if (type == KeyType.SECRET) ",\n  \"warning\": \"KEEP SECRET.\"" else ""
        return "{\n  \"algorithm\": \"$ALGORITHM\",\n  \"type\": \"${type.json}\",\n  \"key\": \"$b64\",\n  \"size\": ${key.size}$warning\n}\n"
    }

    fun parseKeyFile(text: String): KeyFile {
        val obj = try { FlatJson.parse(text) } catch (e: IllegalArgumentException) {
            throw FortressException.InvalidKey("not a Fortress key file")
        }
        if (obj["algorithm"] != ALGORITHM) throw FortressException.InvalidKey("not an $ALGORITHM key")
        val type = KeyType.entries.firstOrNull { it.json == obj["type"] }
            ?: throw FortressException.InvalidKey("unknown key type")
        val key = try { Base64.getDecoder().decode(obj["key"] ?: "") } catch (e: IllegalArgumentException) {
            throw FortressException.InvalidKey("key is not valid base64")
        }
        val expected = if (type == KeyType.PUBLIC) PUBLIC_KEY_SIZE else SECRET_KEY_SIZE
        if (key.size != expected) throw FortressException.InvalidKey("wrong key length")
        return KeyFile(type, key)
    }

    /** Short, human-comparable fingerprint (first 8 bytes of SHA3-256 of the public key). */
    fun fingerprint(publicKey: ByteArray): String =
        Primitives.sha3_256(publicKey).take(8).joinToString(":") { "%02X".format(it) }

    /** Derive the public key embedded in an expanded FIPS 203 secret key (dk = dk_pke ‖ ek ‖ H(ek) ‖ z). */
    fun publicKeyFromSecret(secretKey: ByteArray): ByteArray {
        if (secretKey.size != SECRET_KEY_SIZE) throw FortressException.InvalidKey("wrong secret key length")
        val start = 384 * 4
        return secretKey.copyOfRange(start, start + PUBLIC_KEY_SIZE)
    }
}

/** Minimal parser for flat JSON objects whose values are strings or numbers (key files only). */
internal object FlatJson {
    fun parse(text: String): Map<String, String> {
        val s = text.trim()
        require(s.startsWith("{") && s.endsWith("}"))
        val out = HashMap<String, String>()
        var i = 1
        fun ws() { while (i < s.length && s[i].isWhitespace()) i++ }
        fun str(): String {
            require(s[i] == '"'); i++
            val sb = StringBuilder()
            while (true) {
                require(i < s.length)
                val c = s[i++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        require(i < s.length)
                        when (val e = s[i++]) {
                            '"', '\\', '/' -> sb.append(e)
                            'n' -> sb.append('\n'); 't' -> sb.append('\t'); 'r' -> sb.append('\r')
                            'b' -> sb.append('\b'); 'f' -> sb.append('\u000C')
                            'u' -> { require(i + 4 <= s.length); sb.append(s.substring(i, i + 4).toInt(16).toChar()); i += 4 }
                            else -> throw IllegalArgumentException("bad escape")
                        }
                    }
                    else -> sb.append(c)
                }
            }
        }
        ws()
        if (i < s.length - 1) {
            while (true) {
                ws(); val k = str(); ws()
                require(s[i] == ':'); i++; ws()
                val v = if (s[i] == '"') str() else {
                    val st = i
                    while (i < s.length && s[i] != ',' && s[i] != '}' && !s[i].isWhitespace()) i++
                    s.substring(st, i)
                }
                out[k] = v
                ws()
                if (s[i] == ',') { i++; continue }
                require(s[i] == '}' && i == s.length - 1)
                break
            }
        }
        return out
    }
}
