import Crypto
import Foundation
import LocalAuthentication
import Security
import SwiftASN1
import X509

public enum EnclaveKeyError: Error, CustomStringConvertible {
    case secureEnclaveUnavailable
    case accessControl(String)
    case notMLDSA65(String)
    case badSignature
    case unsupportedAlgorithm
    case notExportable

    public var description: String {
        switch self {
        case .secureEnclaveUnavailable:
            return "this Mac has no Secure Enclave"
        case let .accessControl(msg):
            return "could not build access control: \(msg)"
        case let .notMLDSA65(key):
            return "public key is \(key), not ML-DSA-65; enclave-ca 0.1 made P-256 keys, which this version can't use"
        case .badSignature:
            return "the Secure Enclave returned a signature that does not verify"
        case .unsupportedAlgorithm:
            return "a Secure Enclave key signs only with ML-DSA-65"
        case .notExportable:
            return "a Secure Enclave key can't be exported"
        }
    }
}

/// What a client key needs on each use.
public enum ClientKeyAccess: String, CaseIterable, Sendable {
    case none
    case userPresence = "user-presence"
    case passcode

    public init(flag: String) throws {
        guard let mode = Self(rawValue: flag) else {
            let modes = Self.allCases.map(\.rawValue).joined(separator: ", ")
            throw UsageError(description: "--access must be one of \(modes), got \"\(flag)\"")
        }
        self = mode
    }

    public var flags: SecAccessControlCreateFlags {
        switch self {
        case .none: return [.privateKeyUsage]
        case .userPresence: return [.privateKeyUsage, .userPresence]
        case .passcode: return [.privateKeyUsage, .devicePasscode]
        }
    }

    public var protection: CFString {
        self == .none ? kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    }
}

/// An ML-DSA-65 key in this Mac's Secure Enclave, usable as a `Certificate.PrivateKey`.
///
/// The private key never leaves the enclave. The file on disk holds `dataRepresentation`:
/// a blob wrapped by this device's enclave, useless on any other machine.
///
/// The CA key, and a client key made with access `user-presence` or `passcode`, need user presence
/// on every signature; a client key made with access `none` needs nothing.
/// `.userPresence` survives adding or removing a fingerprint, unlike `.biometryCurrentSet`,
/// so enrolling a finger does not destroy the CA. Each load uses a fresh LAContext, so one
/// approval never covers a second signature.
public struct EnclaveKey: CustomPrivateKey {
    public static let defaultPEMDiscriminator = "PRIVATE KEY"

    let key: SecureEnclave.MLDSA65.PrivateKey

    public var dataRepresentation: Data { key.dataRepresentation }
    public var publicKey: Certificate.PublicKey { Certificate.PublicKey(key.publicKey) }
    public var defaultSignatureAlgorithm: Certificate.SignatureAlgorithm { .mldsa65 }
    public var supportedSignatureAlgorithms: [Certificate.SignatureAlgorithm] { [.mldsa65] }

    /// CryptoKit returns an empty signature, and no error, for input that isn't `Data` (macOS 27.2).
    public func signature(for bytes: some DataProtocol) throws -> Data {
        let data = Data(bytes)
        let signature = try key.signature(for: data)
        guard key.publicKey.isValidSignature(signature, for: data) else { throw EnclaveKeyError.badSignature }
        return signature
    }

    public func signSynchronously(
        bytes: some DataProtocol,
        signatureAlgorithm: Certificate.SignatureAlgorithm
    ) throws -> Certificate.Signature {
        guard signatureAlgorithm == .mldsa65 else { throw EnclaveKeyError.unsupportedAlgorithm }
        return try Certificate.Signature(
            signatureAlgorithm: .mldsa65,
            signatureBytes: ASN1BitString(bytes: ArraySlice(signature(for: bytes)))
        )
    }

    public func serialize(into _: inout DER.Serializer) throws { throw EnclaveKeyError.notExportable }

    public static func == (a: Self, b: Self) -> Bool { a.publicKey == b.publicKey }
    public func hash(into hasher: inout Hasher) { hasher.combine(publicKey) }

    public static func create(access mode: ClientKeyAccess) throws -> EnclaveKey {
        guard SecureEnclave.isAvailable else { throw EnclaveKeyError.secureEnclaveUnavailable }
        var err: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, mode.protection, mode.flags, &err) else {
            throw EnclaveKeyError.accessControl(String(describing: err?.takeRetainedValue()))
        }
        return EnclaveKey(key: try SecureEnclave.MLDSA65.PrivateKey(accessControl: access))
    }

    /// Checks that `key` is ML-DSA-65, the only kind of key this tool makes.
    public static func check(_ key: Certificate.PublicKey) throws {
        guard MLDSA65.PublicKey(key) != nil else { throw EnclaveKeyError.notMLDSA65(key.description) }
    }

    /// `reason` is shown only if the key requires user presence.
    public static func load(_ blob: Data, reason: String) throws -> EnclaveKey {
        let ctx = LAContext()
        ctx.localizedReason = reason
        return EnclaveKey(key: try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: blob, authenticationContext: ctx))
    }
}
