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
// a dictionary. It does follow the contract's blob layout: every blob starts
// with the 16-byte id of the wrapping key that made it, so a blob from
// another device is reported as KeyInvalidated, not Failed.
final class MemoryWrapper: KeyWrapper, @unchecked Sendable {
    private struct Slot: Hashable {
        let keyName: String
        let protection: ProtectionClass
    }

    private let lock = NSLock()
    private var keyIds: [Slot: Data] = [:]
    private var blobs: [Data: Data] = [:]
    private var nextError: [ProtectionClass: KeyWrapperError] = [:]
    private(set) var wraps: [ProtectionClass: Int] = [:]
    private(set) var unwraps: [ProtectionClass: Int] = [:]

    private static func randomId() -> Data {
        withUnsafeBytes(of: UUID().uuid) { Data($0) }
    }

    /// Makes the next call for `protection` throw `error`, once.
    func failNext(_ protection: ProtectionClass, _ error: KeyWrapperError) {
        lock.lock()
        defer { lock.unlock() }
        nextError[protection] = error
    }

    private func takeError(_ protection: ProtectionClass) throws {
        if let error = nextError.removeValue(forKey: protection) {
            throw error
        }
    }

    func wrap(keyName: String, protection: ProtectionClass, plaintext: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        wraps[protection, default: 0] += 1
        try takeError(protection)
        let slot = Slot(keyName: keyName, protection: protection)
        let keyId = keyIds[slot] ?? MemoryWrapper.randomId()
        keyIds[slot] = keyId
        let blob = keyId + MemoryWrapper.randomId()
        blobs[blob] = plaintext
        return blob
    }

    func unwrap(keyName: String, protection: ProtectionClass, wrapped: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        unwraps[protection, default: 0] += 1
        try takeError(protection)
        guard let keyId = keyIds[Slot(keyName: keyName, protection: protection)],
              wrapped.count >= 16, wrapped.prefix(16) == keyId else {
            throw KeyWrapperError.KeyInvalidated
        }
        guard let plaintext = blobs[wrapped] else {
            throw KeyWrapperError.Failed(reason: "blob failed authentication")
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

func expectKeyStoreError(_ expected: KeyStoreError, _ message: String, _ body: () throws -> Void) {
    do {
        try body()
        check(false, "\(message): expected \(expected), got no error")
    } catch let error as KeyStoreError {
        check(error == expected, "\(message): expected \(expected), got \(error)")
    } catch {
        check(false, "\(message): unexpected error \(error)")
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

// A cancelled prompt reaches the caller, and device keys still load without
// touching the admin class.
wrapper.failNext(.admin, .UserCancelled)
expectKeyStoreError(.UserCancelled, "a cancelled prompt") {
    _ = try store.logSigningPublicKey(wrapped: created.wrapped)
}
let adminUnwraps = wrapper.unwraps[.admin]
check(try store.spacePublicKeys(wrapped: created.wrapped) == created.publicKeys,
      "device keys load without the admin class")
check(wrapper.unwraps[.admin] == adminUnwraps, "loading device keys never uses the admin class")

// The other wrapper errors come through.
wrapper.failNext(.device, .Locked)
expectKeyStoreError(.Locked, "a device not yet unlocked") {
    _ = try store.spacePublicKeys(wrapped: created.wrapped)
}
wrapper.failNext(.admin, .NotAvailable)
expectKeyStoreError(.NotAvailable, "an unavailable admin class") {
    _ = try store.logSigningPublicKey(wrapped: created.wrapped)
}
wrapper.failNext(.device, .Failed(reason: "simulated platform failure"))
expectKeyStoreError(.WrapperFailed(reason: "simulated platform failure"), "a typed failure keeps its reason") {
    _ = try store.spacePublicKeys(wrapped: created.wrapped)
}

// Keys restored onto another device can't be unwrapped, even where that
// device already has wrapping keys with the same names.
let otherDevice = MemoryWrapper()
let otherStore = DeviceKeyStore(wrapper: otherDevice)
_ = try otherStore.createSpaceKeys(spaceId: spaceId, withLogSigningKey: true)
expectKeyStoreError(.KeyInvalidated, "another device's blob") {
    _ = try otherStore.spacePublicKeys(wrapped: created.wrapped)
}

// An unexpected Swift error becomes a wrapper failure with a fixed reason.
expectKeyStoreError(.WrapperFailed(reason: "unexpected error from the platform key wrapper"), "an unexpected error") {
    _ = try DeviceKeyStore(wrapper: BrokenWrapper()).createSpaceKeys(spaceId: spaceId, withLogSigningKey: false)
}

// A device-only member has no log signing key.
let deviceOnly = try store.createSpaceKeys(spaceId: spaceId, withLogSigningKey: false)
check(deviceOnly.logSigningKey == nil, "a device-only member has no log signing key")
expectKeyStoreError(.NoLogSigningKey, "a device-only member's log key") {
    _ = try store.logSigningPublicKey(wrapped: deviceOnly.wrapped)
}

expectKeyStoreError(.MalformedRecord, "a malformed record") {
    _ = try store.spacePublicKeys(wrapped: Data([1, 2, 3]))
}
expectKeyStoreError(.InvalidSpaceId, "a short space id") {
    _ = try store.createSpaceKeys(spaceId: Data(count: 15), withLogSigningKey: false)
}

print("Swift binding smoke test passed (core \(coreVersion()))")
