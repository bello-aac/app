// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Smoke test: calls the Rust core from Swift through the UniFFI bindings.

import Foundation

func check(_ condition: Bool, _ message: String) {
    if !condition {
        print("FAIL: \(message)")
        exit(1)
    }
}

check(!coreVersion().isEmpty, "coreVersion returns a version")

let want = try makeUtterance(label: "want", spoken: nil)
check(want.spoken == "want", "spoken text defaults to the label")

let more = try makeUtterance(label: "more", spoken: "more please")
check(more.spoken == "more please", "explicit spoken text is kept")

do {
    _ = try makeUtterance(label: "  ", spoken: nil)
    check(false, "an empty label throws")
} catch BelloError.EmptyLabel {
    // Expected.
}

let bar = MessageBar()
bar.push(word: try makeUtterance(label: "I", spoken: nil))
bar.push(word: want)
bar.push(word: more)
bar.backspace()
check(bar.text() == "I want", "message bar builds and trims text")

print("Swift binding smoke test passed (core \(coreVersion()))")
