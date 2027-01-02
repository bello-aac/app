// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Smoke test: calls the Rust core from Kotlin through the UniFFI bindings.

import uniffi.bello_ffi.BelloException
import uniffi.bello_ffi.DeviceKeyStore
import uniffi.bello_ffi.KeyStoreException
import uniffi.bello_ffi.KeyWrapper
import uniffi.bello_ffi.KeyWrapperException
import uniffi.bello_ffi.MessageBar
import uniffi.bello_ffi.ProtectionClass
import uniffi.bello_ffi.coreVersion
import uniffi.bello_ffi.makeUtterance
import java.nio.ByteBuffer
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A trivial in-memory stand-in for the Android Keystore. Not a real wrapper:
 * it keeps the plaintexts in a map. It does follow the contract's blob
 * layout: every blob starts with the 16-byte id of the wrapping key that
 * made it, so a blob from another device is reported as KeyInvalidated, not
 * Failed.
 */
class MemoryWrapper : KeyWrapper {
    private data class Slot(val keyName: String, val protection: ProtectionClass)

    private val keyIds = mutableMapOf<Slot, ByteArray>()
    private val blobs = mutableMapOf<String, ByteArray>()
    private val nextError = mutableMapOf<ProtectionClass, KeyWrapperException>()
    val wraps = mutableMapOf<ProtectionClass, Int>()
    val unwraps = mutableMapOf<ProtectionClass, Int>()

    private fun randomId(): ByteArray {
        val uuid = UUID.randomUUID()
        return ByteBuffer.allocate(16).putLong(uuid.mostSignificantBits).putLong(uuid.leastSignificantBits).array()
    }

    /** Makes the next call for [protection] throw [error], once. */
    @Synchronized
    fun failNext(protection: ProtectionClass, error: KeyWrapperException) {
        nextError[protection] = error
    }

    private fun takeError(protection: ProtectionClass) {
        nextError.remove(protection)?.let { throw it }
    }

    @Synchronized
    override fun wrap(keyName: String, protection: ProtectionClass, plaintext: ByteArray): ByteArray {
        wraps.merge(protection, 1, Int::plus)
        takeError(protection)
        val keyId = keyIds.getOrPut(Slot(keyName, protection)) { randomId() }
        val blob = keyId + randomId()
        blobs[blob.toHex()] = plaintext.copyOf()
        return blob
    }

    @Synchronized
    override fun unwrap(keyName: String, protection: ProtectionClass, wrapped: ByteArray): ByteArray {
        unwraps.merge(protection, 1, Int::plus)
        takeError(protection)
        val keyId = keyIds[Slot(keyName, protection)]
        if (keyId == null || wrapped.size < 16 || !wrapped.copyOfRange(0, 16).contentEquals(keyId)) {
            throw KeyWrapperException.KeyInvalidated()
        }
        val plaintext = blobs[wrapped.toHex()] ?: throw KeyWrapperException.Failed("blob failed authentication")
        return plaintext.copyOf()
    }

    private fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }
}

/** A wrapper that throws an exception outside KeyWrapperException. */
class BrokenWrapper : KeyWrapper {
    override fun wrap(keyName: String, protection: ProtectionClass, plaintext: ByteArray): ByteArray =
        throw IllegalStateException("simulated platform bug")

    override fun unwrap(keyName: String, protection: ProtectionClass, wrapped: ByteArray): ByteArray =
        throw IllegalStateException("simulated platform bug")
}

class BindingSmokeTest {
    @Test
    fun coreVersionIsSet() {
        assertTrue(coreVersion().isNotEmpty())
    }

    @Test
    fun spokenTextDefaultsToLabel() {
        assertEquals("want", makeUtterance("want", null).spoken)
        assertEquals("more please", makeUtterance("more", "more please").spoken)
    }

    @Test
    fun emptyLabelThrows() {
        assertFailsWith<BelloException.EmptyLabel> { makeUtterance("  ", null) }
    }

    @Test
    fun messageBarBuildsAndTrimsText() {
        MessageBar().use { bar ->
            bar.push(makeUtterance("I", null))
            bar.push(makeUtterance("want", null))
            bar.push(makeUtterance("more", null))
            bar.backspace()
            assertEquals("I want", bar.text())
        }
    }

    private val spaceId = ByteArray(16) { 0x42 }

    @Test
    fun keyWrapperRoundTrip() {
        val wrapper = MemoryWrapper()
        DeviceKeyStore(wrapper).use { store ->
            val created = store.createSpaceKeys(spaceId, true)
            assertContentEquals(spaceId, created.publicKeys.spaceId)
            assertEquals(32, created.publicKeys.contentSigningKey.size)
            assertEquals(1216, created.publicKeys.kemKey.size)
            assertEquals(32, created.logSigningKey?.size)
            assertEquals(2, wrapper.wraps[ProtectionClass.DEVICE])
            assertEquals(1, wrapper.wraps[ProtectionClass.ADMIN])

            val loaded = store.spacePublicKeys(created.wrapped)
            assertContentEquals(created.publicKeys.contentSigningKey, loaded.contentSigningKey)
            assertContentEquals(created.publicKeys.kemKey, loaded.kemKey)
            assertContentEquals(created.logSigningKey, store.logSigningPublicKey(created.wrapped))
        }
    }

    @Test
    fun keyWrapperErrors() {
        val wrapper = MemoryWrapper()
        DeviceKeyStore(wrapper).use { store ->
            val created = store.createSpaceKeys(spaceId, true)

            // A cancelled prompt reaches the caller, and device keys still
            // load without touching the admin class.
            wrapper.failNext(ProtectionClass.ADMIN, KeyWrapperException.UserCancelled())
            assertFailsWith<KeyStoreException.UserCancelled> { store.logSigningPublicKey(created.wrapped) }
            val adminUnwraps = wrapper.unwraps[ProtectionClass.ADMIN]
            assertContentEquals(
                created.publicKeys.contentSigningKey,
                store.spacePublicKeys(created.wrapped).contentSigningKey,
            )
            assertEquals(adminUnwraps, wrapper.unwraps[ProtectionClass.ADMIN])

            // The other wrapper errors come through.
            wrapper.failNext(ProtectionClass.DEVICE, KeyWrapperException.Locked())
            assertFailsWith<KeyStoreException.Locked> { store.spacePublicKeys(created.wrapped) }
            wrapper.failNext(ProtectionClass.ADMIN, KeyWrapperException.NotAvailable())
            assertFailsWith<KeyStoreException.NotAvailable> { store.logSigningPublicKey(created.wrapped) }
            wrapper.failNext(ProtectionClass.DEVICE, KeyWrapperException.Failed("simulated platform failure"))
            val failed = assertFailsWith<KeyStoreException.WrapperFailed> { store.spacePublicKeys(created.wrapped) }
            assertEquals("simulated platform failure", failed.reason)

            // Keys restored onto another device can't be unwrapped, even
            // where that device already has wrapping keys with the same names.
            DeviceKeyStore(MemoryWrapper()).use { other ->
                other.createSpaceKeys(spaceId, true)
                assertFailsWith<KeyStoreException.KeyInvalidated> { other.spacePublicKeys(created.wrapped) }
            }

            // A device-only member has no log signing key.
            val deviceOnly = store.createSpaceKeys(spaceId, false)
            assertNull(deviceOnly.logSigningKey)
            assertFailsWith<KeyStoreException.NoLogSigningKey> { store.logSigningPublicKey(deviceOnly.wrapped) }

            assertFailsWith<KeyStoreException.MalformedRecord> { store.spacePublicKeys(byteArrayOf(1, 2, 3)) }
            assertFailsWith<KeyStoreException.InvalidSpaceId> { store.createSpaceKeys(ByteArray(15), false) }
        }

        // An unexpected Kotlin exception becomes a wrapper failure with a
        // fixed reason: no stack trace crosses into Rust.
        DeviceKeyStore(BrokenWrapper()).use { store ->
            val failed = assertFailsWith<KeyStoreException.WrapperFailed> { store.createSpaceKeys(spaceId, false) }
            assertEquals("unexpected error from the platform key wrapper", failed.reason)
            assertFalse(failed.reason.contains("\n\tat "))
        }
    }
}
