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

/// Shared DER encoding for ML-DSA (RFC 9881) and ML-KEM (RFC 9935) keys.
///
/// Both RFCs use an `AlgorithmIdentifier` with absent parameters, a `SubjectPublicKeyInfo` whose
/// BIT STRING holds the raw FIPS public key, and a PKCS#8 private key whose OCTET STRING holds a
/// CHOICE of `seed [0] IMPLICIT OCTET STRING`, `expandedKey OCTET STRING`, or
/// `both SEQUENCE { seed, expandedKey }`. We only write the seed form (the RECOMMENDED one).
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
enum PostQuantumKeyDER {
    static let mldsa65: ASN1ObjectIdentifier = [2, 16, 840, 1, 101, 3, 4, 3, 18]
    static let mldsa87: ASN1ObjectIdentifier = [2, 16, 840, 1, 101, 3, 4, 3, 19]
    static let mlkem768: ASN1ObjectIdentifier = [2, 16, 840, 1, 101, 3, 4, 4, 2]
    static let mlkem1024: ASN1ObjectIdentifier = [2, 16, 840, 1, 101, 3, 4, 4, 3]

    private static let seedIdentifier = ASN1Identifier(tagWithNumber: 0, tagClass: .contextSpecific)

    static func publicKeyDER(oid: ASN1ObjectIdentifier, rawRepresentation: Data) -> Data {
        let spki = SubjectPublicKeyInfo(
            algorithmIdentifier: .init(algorithm: oid, parameters: nil),
            key: Array(rawRepresentation)
        )
        var serializer = DER.Serializer()
        // Serializing this key can't throw
        try! serializer.serialize(spki)
        return Data(serializer.serializedBytes)
    }

    static func rawPublicKey(fromDER der: [UInt8], oid: ASN1ObjectIdentifier) throws -> Data {
        let spki = try SubjectPublicKeyInfo(derEncoded: der)
        guard spki.algorithmIdentifier == .init(algorithm: oid, parameters: nil), spki.key.paddingBits == 0 else {
            throw CryptoKitASN1Error.invalidASN1Object
        }
        return Data(spki.key.bytes)
    }

    static func privateKeyDER(oid: ASN1ObjectIdentifier, seed: Data) -> Data {
        var choice = DER.Serializer()
        // Serializing this key can't throw
        try! ASN1OctetString(contentBytes: Array(seed)[...]).serialize(into: &choice, withIdentifier: seedIdentifier)

        var serializer = DER.Serializer()
        try! serializer.appendConstructedNode(identifier: .sequence) { coder in
            try coder.serialize(0)
            try coder.serialize(RFC5480AlgorithmIdentifier(algorithm: oid, parameters: nil))
            try coder.serialize(ASN1OctetString(contentBytes: choice.serializedBytes[...]))
        }
        return Data(serializer.serializedBytes)
    }

    /// Returns the seed of a PKCS#8 private key.
    ///
    /// The `seed` and `both` forms are accepted. For `both` the expanded key is only length-checked and
    /// otherwise ignored, because the key types offer no way to import or compare an expanded key; the key is
    /// always re-derived from the seed. The `expandedKey`-only form is rejected: the seed can't be recovered from it.
    static func seed(
        fromPKCS8 der: [UInt8],
        oid: ASN1ObjectIdentifier,
        seedSize: Int,
        expandedKeySize: Int
    ) throws -> Data {
        try DER.sequence(DER.parse(der), identifier: .sequence) { nodes in
            let version = try Int(derEncoded: &nodes)
            guard version == 0 || version == 1 else {
                throw CryptoKitASN1Error.invalidASN1Object
            }
            let algorithm = try RFC5480AlgorithmIdentifier(derEncoded: &nodes)
            guard algorithm == RFC5480AlgorithmIdentifier(algorithm: oid, parameters: nil) else {
                throw CryptoKitASN1Error.invalidASN1Object
            }
            let privateKey = try ASN1OctetString(derEncoded: &nodes)
            // Attributes and the optional embedded public key are ignored.
            while nodes.next() != nil {}

            let choice = try DER.parse(Array(privateKey.bytes))
            let seed: ASN1OctetString
            if choice.identifier == seedIdentifier {
                seed = try ASN1OctetString(derEncoded: choice, withIdentifier: seedIdentifier)
            } else if choice.identifier == .sequence {
                seed = try DER.sequence(choice, identifier: .sequence) { inner in
                    let seed = try ASN1OctetString(derEncoded: &inner)
                    let expanded = try ASN1OctetString(derEncoded: &inner)
                    guard expanded.bytes.count == expandedKeySize else {
                        throw CryptoKitASN1Error.invalidASN1Object
                    }
                    return seed
                }
            } else {
                throw CryptoKitASN1Error.invalidASN1Object
            }
            guard seed.bytes.count == seedSize else {
                throw CryptoKitASN1Error.invalidASN1Object
            }
            return Data(seed.bytes)
        }
    }
}
