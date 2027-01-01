// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Smoke test: calls the Rust core from Kotlin through the UniFFI bindings.

import uniffi.bello_ffi.BelloException
import uniffi.bello_ffi.MessageBar
import uniffi.bello_ffi.coreVersion
import uniffi.bello_ffi.makeUtterance
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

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
}
