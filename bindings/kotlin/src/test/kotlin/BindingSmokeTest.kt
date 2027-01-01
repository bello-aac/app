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
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * A trivial in-memory stand-in for the Android Keystore. Not a real wrapper:
 * it keeps the plaintexts in a map and hands back a random handle as the
 * "blob".
 */
class MemoryWrapper : KeyWrapper {
    private data class Entry(val keyName: String, val protection: ProtectionClass, val plaintext: ByteArray)

    private val blobs = mutableMapOf<String, Entry>()
    val wraps = mutableMapOf<ProtectionClass, Int>()
    val unwraps = mutableMapOf<ProtectionClass, Int>()

    @Volatile
    var cancelAdmin = false

    @Synchronized
    override fun wrap(keyName: String, protection: ProtectionClass, plaintext: ByteArray): ByteArray {
        wraps.merge(protection, 1, Int::plus)
        val handle = UUID.randomUUID().toString()
        blobs[handle] = Entry(keyName, protection, plaintext.copyOf())
        return handle.toByteArray()
    }

    @Synchronized
    override fun unwrap(keyName: String, protection: ProtectionClass, wrapped: ByteArray): ByteArray {
        unwraps.merge(protection, 1, Int::plus)
        if (protection == ProtectionClass.ADMIN && cancelAdmin) {
            throw KeyWrapperException.UserCancelled()
        }
        val entry = blobs[String(wrapped)]
        if (entry == null || entry.keyName != keyName || entry.protection != protection) {
            throw KeyWrapperException.KeyInvalidated()
        }
        return entry.plaintext.copyOf()
    }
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
            wrapper.cancelAdmin = true
            assertFailsWith<KeyStoreException.UserCancelled> { store.logSigningPublicKey(created.wrapped) }
            val adminUnwraps = wrapper.unwraps[ProtectionClass.ADMIN]
            assertContentEquals(
                created.publicKeys.contentSigningKey,
                store.spacePublicKeys(created.wrapped).contentSigningKey,
            )
            assertEquals(adminUnwraps, wrapper.unwraps[ProtectionClass.ADMIN])

            // Keys restored onto another device can't be unwrapped.
            DeviceKeyStore(MemoryWrapper()).use { other ->
                assertFailsWith<KeyStoreException.KeyInvalidated> { other.spacePublicKeys(created.wrapped) }
            }

            assertFailsWith<KeyStoreException.InvalidSpaceId> { store.createSpaceKeys(ByteArray(15), false) }
        }

        // An unexpected Kotlin exception becomes a wrapper failure.
        DeviceKeyStore(BrokenWrapper()).use { store ->
            assertFailsWith<KeyStoreException.WrapperFailed> { store.createSpaceKeys(spaceId, false) }
        }
    }
}
