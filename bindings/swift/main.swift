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

// KeyWrapper callback interface: a trivial in-memory stand-in for the
// Keychain and Secure Enclave. Not a real wrapper: it keeps the plaintexts in
// a dictionary and hands back a random handle as the "blob".
final class MemoryWrapper: KeyWrapper, @unchecked Sendable {
    private let lock = NSLock()
    private var blobs: [Data: (String, ProtectionClass, Data)] = [:]
    private(set) var wraps: [ProtectionClass: Int] = [:]
    private(set) var unwraps: [ProtectionClass: Int] = [:]
    var cancelAdmin = false

    func wrap(keyName: String, protection: ProtectionClass, plaintext: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        wraps[protection, default: 0] += 1
        let handle = withUnsafeBytes(of: UUID().uuid) { Data($0) }
        blobs[handle] = (keyName, protection, plaintext)
        return handle
    }

    func unwrap(keyName: String, protection: ProtectionClass, wrapped: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        unwraps[protection, default: 0] += 1
        if protection == .admin && cancelAdmin {
            throw KeyWrapperError.UserCancelled
        }
        guard let (name, storedClass, plaintext) = blobs[wrapped],
              name == keyName, storedClass == protection else {
            throw KeyWrapperError.KeyInvalidated
        }
        return plaintext
    }
}

struct UnexpectedError: Error {}

// A wrapper that throws an error outside KeyWrapperError.
final class BrokenWrapper: KeyWrapper, @unchecked Sendable {
    func wrap(keyName: String, protection: ProtectionClass, plaintext: Data) throws -> Data {
        throw UnexpectedError()
    }

    func unwrap(keyName: String, protection: ProtectionClass, wrapped: Data) throws -> Data {
        throw UnexpectedError()
    }
}

let wrapper = MemoryWrapper()
let store = DeviceKeyStore(wrapper: wrapper)
let spaceId = Data(repeating: 0x42, count: 16)
let created = try store.createSpaceKeys(spaceId: spaceId, withLogSigningKey: true)
check(created.publicKeys.spaceId == spaceId, "new keys are for the space")
check(created.publicKeys.contentSigningKey.count == 32, "content signing public key is 32 bytes")
check(created.publicKeys.kemKey.count == 1216, "KEM public key is 1216 bytes")
check(created.logSigningKey?.count == 32, "log signing public key is 32 bytes")
check(wrapper.wraps[.device] == 2 && wrapper.wraps[.admin] == 1, "keys are wrapped under the right classes")

// Round trip through the Swift wrapper.
check(try store.spacePublicKeys(wrapped: created.wrapped) == created.publicKeys,
      "device keys unwrap to the same public keys")
check(try store.logSigningPublicKey(wrapped: created.wrapped) == created.logSigningKey,
      "log signing key unwraps to the same public key")

// Error path: a cancelled prompt reaches the caller, and device keys still
// load without touching the admin class.
wrapper.cancelAdmin = true
do {
    _ = try store.logSigningPublicKey(wrapped: created.wrapped)
    check(false, "a cancelled prompt throws")
} catch KeyStoreError.UserCancelled {
    // Expected.
}
let adminUnwraps = wrapper.unwraps[.admin]
check(try store.spacePublicKeys(wrapped: created.wrapped) == created.publicKeys,
      "device keys load while admin verification is refused")
check(wrapper.unwraps[.admin] == adminUnwraps, "loading device keys never uses the admin class")

// Keys restored onto another device (another wrapper) can't be unwrapped.
do {
    _ = try DeviceKeyStore(wrapper: MemoryWrapper()).spacePublicKeys(wrapped: created.wrapped)
    check(false, "another device's keys throw")
} catch KeyStoreError.KeyInvalidated {
    // Expected.
}

// An unexpected Swift error becomes a wrapper failure.
do {
    _ = try DeviceKeyStore(wrapper: BrokenWrapper()).createSpaceKeys(spaceId: spaceId, withLogSigningKey: false)
    check(false, "an unexpected error throws")
} catch KeyStoreError.WrapperFailed {
    // Expected.
}

do {
    _ = try store.createSpaceKeys(spaceId: Data(count: 15), withLogSigningKey: false)
    check(false, "a short space id throws")
} catch KeyStoreError.InvalidSpaceId {
    // Expected.
}

print("Swift binding smoke test passed (core \(coreVersion()))")
