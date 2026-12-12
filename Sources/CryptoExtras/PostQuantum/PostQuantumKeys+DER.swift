//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftCrypto open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftCrypto project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftCrypto project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import SwiftASN1

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension MLDSA65.PublicKey {
    /// A Distinguished Encoding Rules (DER) encoded `SubjectPublicKeyInfo` representation of the public key.
    public var derRepresentation: Data {
        PostQuantumKeyDER.publicKeyDER(oid: PostQuantumKeyDER.mldsa65, rawRepresentation: self.rawRepresentation)
    }

    /// A Privacy-Enhanced Mail (PEM) representation of the public key.
    public var pemRepresentation: String {
        ASN1.PEMDocument(type: "PUBLIC KEY", derBytes: self.derRepresentation).pemString
    }

    /// Creates a MLDSA65 public key from a Privacy-Enhanced Mail (PEM) representation.
    ///
    /// - Parameter pemRepresentation: A PEM representation of the key.
    public init(pemRepresentation: String) throws {
        let document = try ASN1.PEMDocument(pemString: pemRepresentation)
        guard document.type == "PUBLIC KEY" else {
            throw CryptoKitASN1Error.invalidPEMDocument
        }
        try self.init(derRepresentation: document.derBytes)
    }

    /// Creates a MLDSA65 public key from a DER-encoded `SubjectPublicKeyInfo`.
    ///
    /// - Parameter derRepresentation: A DER-encoded representation of the key.
    public init<Bytes: RandomAccessCollection>(derRepresentation: Bytes) throws where Bytes.Element == UInt8 {
        let raw = try PostQuantumKeyDER.rawPublicKey(fromDER: Array(derRepresentation), oid: PostQuantumKeyDER.mldsa65)
        try self.init(rawRepresentation: raw)
    }
}

@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension MLDSA65.PrivateKey {
    /// A DER-encoded PKCS#8 representation of the private key, using the `seed` form.
    public var derRepresentation: Data {
        PostQuantumKeyDER.privateKeyDER(oid: PostQuantumKeyDER.mldsa65, seed: self.seedRepresentation)
    }

    /// A Privacy-Enhanced Mail (PEM) PKCS#8 representation of the private key.
    public var pemRepresentation: String {
        ASN1.PEMDocument(type: "PRIVATE KEY", derBytes: self.derRepresentation).pemString
    }

    /// Creates a MLDSA65 private key from a Privacy-Enhanced Mail (PEM) PKCS#8 representation.
    ///
    /// - Parameter pemRepresentation: A PEM representation of the key.
    public init(pemRepresentation: String) throws {
        let document = try ASN1.PEMDocument(pemString: pemRepresentation)
        guard document.type == "PRIVATE KEY" else {
            throw CryptoKitASN1Error.invalidPEMDocument
        }
        try self.init(derRepresentation: document.derBytes)
    }

    /// Creates a MLDSA65 private key from a DER-encoded PKCS#8 representation.
    ///
    /// The `seed` and `both` forms are accepted. For `both`, the key is derived from the seed and the
    /// expanded key is not compared. Keys that only contain the expanded key are rejected.
    ///
    /// - Parameter derRepresentation: A DER-encoded representation of the key.
    public init<Bytes: RandomAccessCollection>(derRepresentation: Bytes) throws where Bytes.Element == UInt8 {
        let seed = try PostQuantumKeyDER.seed(
            fromPKCS8: Array(derRepresentation),
            oid: PostQuantumKeyDER.mldsa65,
            seedSize: 32,
            expandedKeySize: 4032
        )
        try self.init(seedRepresentation: seed, publicKey: nil)
    }
}

@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension MLDSA87.PublicKey {
    /// A Distinguished Encoding Rules (DER) encoded `SubjectPublicKeyInfo` representation of the public key.
    public var derRepresentation: Data {
        PostQuantumKeyDER.publicKeyDER(oid: PostQuantumKeyDER.mldsa87, rawRepresentation: self.rawRepresentation)
    }

    /// A Privacy-Enhanced Mail (PEM) representation of the public key.
    public var pemRepresentation: String {
        ASN1.PEMDocument(type: "PUBLIC KEY", derBytes: self.derRepresentation).pemString
    }

    /// Creates a MLDSA87 public key from a Privacy-Enhanced Mail (PEM) representation.
    ///
    /// - Parameter pemRepresentation: A PEM representation of the key.
    public init(pemRepresentation: String) throws {
        let document = try ASN1.PEMDocument(pemString: pemRepresentation)
        guard document.type == "PUBLIC KEY" else {
            throw CryptoKitASN1Error.invalidPEMDocument
        }
        try self.init(derRepresentation: document.derBytes)
    }

    /// Creates a MLDSA87 public key from a DER-encoded `SubjectPublicKeyInfo`.
    ///
    /// - Parameter derRepresentation: A DER-encoded representation of the key.
    public init<Bytes: RandomAccessCollection>(derRepresentation: Bytes) throws where Bytes.Element == UInt8 {
        let raw = try PostQuantumKeyDER.rawPublicKey(fromDER: Array(derRepresentation), oid: PostQuantumKeyDER.mldsa87)
        try self.init(rawRepresentation: raw)
    }
}

@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension MLDSA87.PrivateKey {
    /// A DER-encoded PKCS#8 representation of the private key, using the `seed` form.
    public var derRepresentation: Data {
        PostQuantumKeyDER.privateKeyDER(oid: PostQuantumKeyDER.mldsa87, seed: self.seedRepresentation)
    }

    /// A Privacy-Enhanced Mail (PEM) PKCS#8 representation of the private key.
    public var pemRepresentation: String {
        ASN1.PEMDocument(type: "PRIVATE KEY", derBytes: self.derRepresentation).pemString
    }

    /// Creates a MLDSA87 private key from a Privacy-Enhanced Mail (PEM) PKCS#8 representation.
    ///
    /// - Parameter pemRepresentation: A PEM representation of the key.
    public init(pemRepresentation: String) throws {
        let document = try ASN1.PEMDocument(pemString: pemRepresentation)
        guard document.type == "PRIVATE KEY" else {
            throw CryptoKitASN1Error.invalidPEMDocument
        }
        try self.init(derRepresentation: document.derBytes)
    }

    /// Creates a MLDSA87 private key from a DER-encoded PKCS#8 representation.
    ///
    /// The `seed` and `both` forms are accepted. For `both`, the key is derived from the seed and the
    /// expanded key is not compared. Keys that only contain the expanded key are rejected.
    ///
    /// - Parameter derRepresentation: A DER-encoded representation of the key.
    public init<Bytes: RandomAccessCollection>(derRepresentation: Bytes) throws where Bytes.Element == UInt8 {
        let seed = try PostQuantumKeyDER.seed(
            fromPKCS8: Array(derRepresentation),
            oid: PostQuantumKeyDER.mldsa87,
            seedSize: 32,
            expandedKeySize: 4896
        )
        try self.init(seedRepresentation: seed, publicKey: nil)
    }
}

@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension MLKEM768.PublicKey {
    /// A Distinguished Encoding Rules (DER) encoded `SubjectPublicKeyInfo` representation of the public key.
    public var derRepresentation: Data {
        PostQuantumKeyDER.publicKeyDER(oid: PostQuantumKeyDER.mlkem768, rawRepresentation: self.rawRepresentation)
    }

    /// A Privacy-Enhanced Mail (PEM) representation of the public key.
    public var pemRepresentation: String {
        ASN1.PEMDocument(type: "PUBLIC KEY", derBytes: self.derRepresentation).pemString
    }

    /// Creates a MLKEM768 public key from a Privacy-Enhanced Mail (PEM) representation.
    ///
    /// - Parameter pemRepresentation: A PEM representation of the key.
    public init(pemRepresentation: String) throws {
        let document = try ASN1.PEMDocument(pemString: pemRepresentation)
        guard document.type == "PUBLIC KEY" else {
            throw CryptoKitASN1Error.invalidPEMDocument
        }
        try self.init(derRepresentation: document.derBytes)
    }

    /// Creates a MLKEM768 public key from a DER-encoded `SubjectPublicKeyInfo`.
    ///
    /// - Parameter derRepresentation: A DER-encoded representation of the key.
    public init<Bytes: RandomAccessCollection>(derRepresentation: Bytes) throws where Bytes.Element == UInt8 {
        let raw = try PostQuantumKeyDER.rawPublicKey(fromDER: Array(derRepresentation), oid: PostQuantumKeyDER.mlkem768)
        try self.init(rawRepresentation: raw)
    }
}

@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension MLKEM768.PrivateKey {
    /// A DER-encoded PKCS#8 representation of the private key, using the `seed` form.
    public var derRepresentation: Data {
        PostQuantumKeyDER.privateKeyDER(oid: PostQuantumKeyDER.mlkem768, seed: self.seedRepresentation)
    }

    /// A Privacy-Enhanced Mail (PEM) PKCS#8 representation of the private key.
    public var pemRepresentation: String {
        ASN1.PEMDocument(type: "PRIVATE KEY", derBytes: self.derRepresentation).pemString
    }

    /// Creates a MLKEM768 private key from a Privacy-Enhanced Mail (PEM) PKCS#8 representation.
    ///
    /// - Parameter pemRepresentation: A PEM representation of the key.
    public init(pemRepresentation: String) throws {
        let document = try ASN1.PEMDocument(pemString: pemRepresentation)
        guard document.type == "PRIVATE KEY" else {
            throw CryptoKitASN1Error.invalidPEMDocument
        }
        try self.init(derRepresentation: document.derBytes)
    }

    /// Creates a MLKEM768 private key from a DER-encoded PKCS#8 representation.
    ///
    /// The `seed` and `both` forms are accepted. For `both`, the key is derived from the seed and the
    /// expanded key is not compared. Keys that only contain the expanded key are rejected.
    ///
    /// - Parameter derRepresentation: A DER-encoded representation of the key.
    public init<Bytes: RandomAccessCollection>(derRepresentation: Bytes) throws where Bytes.Element == UInt8 {
        let seed = try PostQuantumKeyDER.seed(
            fromPKCS8: Array(derRepresentation),
            oid: PostQuantumKeyDER.mlkem768,
            seedSize: 64,
            expandedKeySize: 2400
        )
        try self.init(seedRepresentation: seed, publicKey: nil)
    }
}

@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension MLKEM1024.PublicKey {
    /// A Distinguished Encoding Rules (DER) encoded `SubjectPublicKeyInfo` representation of the public key.
    public var derRepresentation: Data {
        PostQuantumKeyDER.publicKeyDER(oid: PostQuantumKeyDER.mlkem1024, rawRepresentation: self.rawRepresentation)
    }

    /// A Privacy-Enhanced Mail (PEM) representation of the public key.
    public var pemRepresentation: String {
        ASN1.PEMDocument(type: "PUBLIC KEY", derBytes: self.derRepresentation).pemString
    }

    /// Creates a MLKEM1024 public key from a Privacy-Enhanced Mail (PEM) representation.
    ///
    /// - Parameter pemRepresentation: A PEM representation of the key.
    public init(pemRepresentation: String) throws {
        let document = try ASN1.PEMDocument(pemString: pemRepresentation)
        guard document.type == "PUBLIC KEY" else {
            throw CryptoKitASN1Error.invalidPEMDocument
        }
        try self.init(derRepresentation: document.derBytes)
    }

    /// Creates a MLKEM1024 public key from a DER-encoded `SubjectPublicKeyInfo`.
    ///
    /// - Parameter derRepresentation: A DER-encoded representation of the key.
    public init<Bytes: RandomAccessCollection>(derRepresentation: Bytes) throws where Bytes.Element == UInt8 {
        let raw = try PostQuantumKeyDER.rawPublicKey(
            fromDER: Array(derRepresentation),
            oid: PostQuantumKeyDER.mlkem1024
        )
        try self.init(rawRepresentation: raw)
    }
}

@available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *)
extension MLKEM1024.PrivateKey {
    /// A DER-encoded PKCS#8 representation of the private key, using the `seed` form.
    public var derRepresentation: Data {
        PostQuantumKeyDER.privateKeyDER(oid: PostQuantumKeyDER.mlkem1024, seed: self.seedRepresentation)
    }

    /// A Privacy-Enhanced Mail (PEM) PKCS#8 representation of the private key.
    public var pemRepresentation: String {
        ASN1.PEMDocument(type: "PRIVATE KEY", derBytes: self.derRepresentation).pemString
    }

    /// Creates a MLKEM1024 private key from a Privacy-Enhanced Mail (PEM) PKCS#8 representation.
    ///
    /// - Parameter pemRepresentation: A PEM representation of the key.
    public init(pemRepresentation: String) throws {
        let document = try ASN1.PEMDocument(pemString: pemRepresentation)
        guard document.type == "PRIVATE KEY" else {
            throw CryptoKitASN1Error.invalidPEMDocument
        }
        try self.init(derRepresentation: document.derBytes)
    }

    /// Creates a MLKEM1024 private key from a DER-encoded PKCS#8 representation.
    ///
    /// The `seed` and `both` forms are accepted. For `both`, the key is derived from the seed and the
    /// expanded key is not compared. Keys that only contain the expanded key are rejected.
    ///
    /// - Parameter derRepresentation: A DER-encoded representation of the key.
    public init<Bytes: RandomAccessCollection>(derRepresentation: Bytes) throws where Bytes.Element == UInt8 {
        let seed = try PostQuantumKeyDER.seed(
            fromPKCS8: Array(derRepresentation),
            oid: PostQuantumKeyDER.mlkem1024,
            seedSize: 64,
            expandedKeySize: 3168
        )
        try self.init(seedRepresentation: seed, publicKey: nil)
    }
}
