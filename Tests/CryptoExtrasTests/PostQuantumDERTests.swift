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

#if !canImport(Darwin) || canImport(CryptoKit, _version: 324.0.4)

import Crypto
import XCTest

@testable import CryptoExtras

final class PostQuantumDERTests: XCTestCase {
    // MARK: MLDSA65

    func testMLDSA65RoundTrip() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLDSA is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        let key = try MLDSA65.PrivateKey()

        let fromDER = try MLDSA65.PrivateKey(derRepresentation: key.derRepresentation)
        XCTAssertEqual(fromDER.seedRepresentation, key.seedRepresentation)
        let fromPEM = try MLDSA65.PrivateKey(pemRepresentation: key.pemRepresentation)
        XCTAssertEqual(fromPEM.seedRepresentation, key.seedRepresentation)
        XCTAssertTrue(key.pemRepresentation.hasPrefix("-----BEGIN PRIVATE KEY-----"))

        let publicKey = key.publicKey
        let publicFromDER = try MLDSA65.PublicKey(derRepresentation: publicKey.derRepresentation)
        XCTAssertEqual(publicFromDER.rawRepresentation, publicKey.rawRepresentation)
        let publicFromPEM = try MLDSA65.PublicKey(pemRepresentation: publicKey.pemRepresentation)
        XCTAssertEqual(publicFromPEM.rawRepresentation, publicKey.rawRepresentation)
        XCTAssertTrue(publicKey.pemRepresentation.hasPrefix("-----BEGIN PUBLIC KEY-----"))
    }

    func testMLDSA65KnownAnswers() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLDSA is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        let seed = Data((0..<32).map { UInt8($0) })

        let fromSeed = try MLDSA65.PrivateKey(pemRepresentation: PostQuantumDERVectors.mldsa65Seed)
        XCTAssertEqual(fromSeed.seedRepresentation, seed)
        // We export the seed form, so the RFC example must be reproduced byte for byte.
        XCTAssertEqual(fromSeed.pemRepresentation, PostQuantumDERVectors.mldsa65Seed.pemNormalized)

        let fromBoth = try MLDSA65.PrivateKey(pemRepresentation: PostQuantumDERVectors.mldsa65Both)
        XCTAssertEqual(fromBoth.seedRepresentation, seed)

        let publicKey = try MLDSA65.PublicKey(pemRepresentation: PostQuantumDERVectors.mldsa65Public)
        XCTAssertEqual(publicKey.pemRepresentation, PostQuantumDERVectors.mldsa65Public.pemNormalized)
        XCTAssertEqual(publicKey.rawRepresentation, fromSeed.publicKey.rawRepresentation)
    }

    func testMLDSA65RejectsInvalidInput() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLDSA is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        // Keys for a different parameter set (different OID) are rejected.
        XCTAssertThrowsError(try MLDSA65.PrivateKey(pemRepresentation: PostQuantumDERVectors.mldsa87Seed))
        XCTAssertThrowsError(try MLDSA65.PrivateKey(pemRepresentation: PostQuantumDERVectors.mldsa87Both))
        XCTAssertThrowsError(try MLDSA65.PublicKey(pemRepresentation: PostQuantumDERVectors.mldsa87Public))

        // Wrong PEM labels.
        XCTAssertThrowsError(try MLDSA65.PrivateKey(pemRepresentation: PostQuantumDERVectors.mldsa65Public))
        XCTAssertThrowsError(try MLDSA65.PublicKey(pemRepresentation: PostQuantumDERVectors.mldsa65Seed))

        // A seed that is one byte too short.
        var shortSeed = try ASN1TestHelpers.der(fromPEM: PostQuantumDERVectors.mldsa65Seed)
        shortSeed.removeLast()
        shortSeed[1] -= 1
        shortSeed[19] -= 1
        shortSeed[21] -= 1
        XCTAssertThrowsError(try MLDSA65.PrivateKey(derRepresentation: shortSeed))

        // The OID of a different parameter set with this parameter set's key bytes.
        var wrongOID = try ASN1TestHelpers.der(fromPEM: PostQuantumDERVectors.mldsa65Public)
        wrongOID[16] = try ASN1TestHelpers.der(fromPEM: PostQuantumDERVectors.mldsa87Public)[16]
        XCTAssertThrowsError(try MLDSA65.PublicKey(derRepresentation: wrongOID))

        // Garbage.
        XCTAssertThrowsError(try MLDSA65.PrivateKey(derRepresentation: [0x01, 0x02, 0x03]))
        XCTAssertThrowsError(try MLDSA65.PublicKey(derRepresentation: [0x01, 0x02, 0x03]))
    }

    func testMLDSA65RejectsExpandedKeyOnly() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLDSA is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        XCTAssertThrowsError(try MLDSA65.PrivateKey(pemRepresentation: PostQuantumDERVectors.mldsa65Expanded))
    }

    // MARK: MLDSA87

    func testMLDSA87RoundTrip() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLDSA is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        let key = try MLDSA87.PrivateKey()

        let fromDER = try MLDSA87.PrivateKey(derRepresentation: key.derRepresentation)
        XCTAssertEqual(fromDER.seedRepresentation, key.seedRepresentation)
        let fromPEM = try MLDSA87.PrivateKey(pemRepresentation: key.pemRepresentation)
        XCTAssertEqual(fromPEM.seedRepresentation, key.seedRepresentation)
        XCTAssertTrue(key.pemRepresentation.hasPrefix("-----BEGIN PRIVATE KEY-----"))

        let publicKey = key.publicKey
        let publicFromDER = try MLDSA87.PublicKey(derRepresentation: publicKey.derRepresentation)
        XCTAssertEqual(publicFromDER.rawRepresentation, publicKey.rawRepresentation)
        let publicFromPEM = try MLDSA87.PublicKey(pemRepresentation: publicKey.pemRepresentation)
        XCTAssertEqual(publicFromPEM.rawRepresentation, publicKey.rawRepresentation)
        XCTAssertTrue(publicKey.pemRepresentation.hasPrefix("-----BEGIN PUBLIC KEY-----"))
    }

    func testMLDSA87KnownAnswers() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLDSA is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        let seed = Data((0..<32).map { UInt8($0) })

        let fromSeed = try MLDSA87.PrivateKey(pemRepresentation: PostQuantumDERVectors.mldsa87Seed)
        XCTAssertEqual(fromSeed.seedRepresentation, seed)
        // We export the seed form, so the RFC example must be reproduced byte for byte.
        XCTAssertEqual(fromSeed.pemRepresentation, PostQuantumDERVectors.mldsa87Seed.pemNormalized)

        let fromBoth = try MLDSA87.PrivateKey(pemRepresentation: PostQuantumDERVectors.mldsa87Both)
        XCTAssertEqual(fromBoth.seedRepresentation, seed)

        let publicKey = try MLDSA87.PublicKey(pemRepresentation: PostQuantumDERVectors.mldsa87Public)
        XCTAssertEqual(publicKey.pemRepresentation, PostQuantumDERVectors.mldsa87Public.pemNormalized)
        XCTAssertEqual(publicKey.rawRepresentation, fromSeed.publicKey.rawRepresentation)
    }

    func testMLDSA87RejectsInvalidInput() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLDSA is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        // Keys for a different parameter set (different OID) are rejected.
        XCTAssertThrowsError(try MLDSA87.PrivateKey(pemRepresentation: PostQuantumDERVectors.mldsa65Seed))
        XCTAssertThrowsError(try MLDSA87.PrivateKey(pemRepresentation: PostQuantumDERVectors.mldsa65Both))
        XCTAssertThrowsError(try MLDSA87.PublicKey(pemRepresentation: PostQuantumDERVectors.mldsa65Public))

        // Wrong PEM labels.
        XCTAssertThrowsError(try MLDSA87.PrivateKey(pemRepresentation: PostQuantumDERVectors.mldsa87Public))
        XCTAssertThrowsError(try MLDSA87.PublicKey(pemRepresentation: PostQuantumDERVectors.mldsa87Seed))

        // A seed that is one byte too short.
        var shortSeed = try ASN1TestHelpers.der(fromPEM: PostQuantumDERVectors.mldsa87Seed)
        shortSeed.removeLast()
        shortSeed[1] -= 1
        shortSeed[19] -= 1
        shortSeed[21] -= 1
        XCTAssertThrowsError(try MLDSA87.PrivateKey(derRepresentation: shortSeed))

        // The OID of a different parameter set with this parameter set's key bytes.
        var wrongOID = try ASN1TestHelpers.der(fromPEM: PostQuantumDERVectors.mldsa87Public)
        wrongOID[16] = try ASN1TestHelpers.der(fromPEM: PostQuantumDERVectors.mldsa65Public)[16]
        XCTAssertThrowsError(try MLDSA87.PublicKey(derRepresentation: wrongOID))

        // Garbage.
        XCTAssertThrowsError(try MLDSA87.PrivateKey(derRepresentation: [0x01, 0x02, 0x03]))
        XCTAssertThrowsError(try MLDSA87.PublicKey(derRepresentation: [0x01, 0x02, 0x03]))
    }

    // MARK: MLKEM768

    func testMLKEM768RoundTrip() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLKEM is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        let key = try MLKEM768.PrivateKey()

        let fromDER = try MLKEM768.PrivateKey(derRepresentation: key.derRepresentation)
        XCTAssertEqual(fromDER.seedRepresentation, key.seedRepresentation)
        let fromPEM = try MLKEM768.PrivateKey(pemRepresentation: key.pemRepresentation)
        XCTAssertEqual(fromPEM.seedRepresentation, key.seedRepresentation)
        XCTAssertTrue(key.pemRepresentation.hasPrefix("-----BEGIN PRIVATE KEY-----"))

        let publicKey = key.publicKey
        let publicFromDER = try MLKEM768.PublicKey(derRepresentation: publicKey.derRepresentation)
        XCTAssertEqual(publicFromDER.rawRepresentation, publicKey.rawRepresentation)
        let publicFromPEM = try MLKEM768.PublicKey(pemRepresentation: publicKey.pemRepresentation)
        XCTAssertEqual(publicFromPEM.rawRepresentation, publicKey.rawRepresentation)
        XCTAssertTrue(publicKey.pemRepresentation.hasPrefix("-----BEGIN PUBLIC KEY-----"))
    }

    func testMLKEM768KnownAnswers() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLKEM is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        let seed = Data((0..<64).map { UInt8($0) })

        let fromSeed = try MLKEM768.PrivateKey(pemRepresentation: PostQuantumDERVectors.mlkem768Seed)
        XCTAssertEqual(fromSeed.seedRepresentation, seed)
        // We export the seed form, so the RFC example must be reproduced byte for byte.
        XCTAssertEqual(fromSeed.pemRepresentation, PostQuantumDERVectors.mlkem768Seed.pemNormalized)

        let fromBoth = try MLKEM768.PrivateKey(pemRepresentation: PostQuantumDERVectors.mlkem768Both)
        XCTAssertEqual(fromBoth.seedRepresentation, seed)

        let publicKey = try MLKEM768.PublicKey(pemRepresentation: PostQuantumDERVectors.mlkem768Public)
        XCTAssertEqual(publicKey.pemRepresentation, PostQuantumDERVectors.mlkem768Public.pemNormalized)
        XCTAssertEqual(publicKey.rawRepresentation, fromSeed.publicKey.rawRepresentation)
    }

    func testMLKEM768RejectsInvalidInput() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLKEM is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        // Keys for a different parameter set (different OID) are rejected.
        XCTAssertThrowsError(try MLKEM768.PrivateKey(pemRepresentation: PostQuantumDERVectors.mlkem1024Seed))
        XCTAssertThrowsError(try MLKEM768.PrivateKey(pemRepresentation: PostQuantumDERVectors.mlkem1024Both))
        XCTAssertThrowsError(try MLKEM768.PublicKey(pemRepresentation: PostQuantumDERVectors.mlkem1024Public))

        // Wrong PEM labels.
        XCTAssertThrowsError(try MLKEM768.PrivateKey(pemRepresentation: PostQuantumDERVectors.mlkem768Public))
        XCTAssertThrowsError(try MLKEM768.PublicKey(pemRepresentation: PostQuantumDERVectors.mlkem768Seed))

        // A seed that is one byte too short.
        var shortSeed = try ASN1TestHelpers.der(fromPEM: PostQuantumDERVectors.mlkem768Seed)
        shortSeed.removeLast()
        shortSeed[1] -= 1
        shortSeed[19] -= 1
        shortSeed[21] -= 1
        XCTAssertThrowsError(try MLKEM768.PrivateKey(derRepresentation: shortSeed))

        // The OID of a different parameter set with this parameter set's key bytes.
        var wrongOID = try ASN1TestHelpers.der(fromPEM: PostQuantumDERVectors.mlkem768Public)
        wrongOID[16] = try ASN1TestHelpers.der(fromPEM: PostQuantumDERVectors.mlkem1024Public)[16]
        XCTAssertThrowsError(try MLKEM768.PublicKey(derRepresentation: wrongOID))

        // Garbage.
        XCTAssertThrowsError(try MLKEM768.PrivateKey(derRepresentation: [0x01, 0x02, 0x03]))
        XCTAssertThrowsError(try MLKEM768.PublicKey(derRepresentation: [0x01, 0x02, 0x03]))
    }

    func testMLKEM768RejectsExpandedKeyOnly() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLKEM is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        XCTAssertThrowsError(try MLKEM768.PrivateKey(pemRepresentation: PostQuantumDERVectors.mlkem768Expanded))
    }

    // MARK: MLKEM1024

    func testMLKEM1024RoundTrip() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLKEM is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        let key = try MLKEM1024.PrivateKey()

        let fromDER = try MLKEM1024.PrivateKey(derRepresentation: key.derRepresentation)
        XCTAssertEqual(fromDER.seedRepresentation, key.seedRepresentation)
        let fromPEM = try MLKEM1024.PrivateKey(pemRepresentation: key.pemRepresentation)
        XCTAssertEqual(fromPEM.seedRepresentation, key.seedRepresentation)
        XCTAssertTrue(key.pemRepresentation.hasPrefix("-----BEGIN PRIVATE KEY-----"))

        let publicKey = key.publicKey
        let publicFromDER = try MLKEM1024.PublicKey(derRepresentation: publicKey.derRepresentation)
        XCTAssertEqual(publicFromDER.rawRepresentation, publicKey.rawRepresentation)
        let publicFromPEM = try MLKEM1024.PublicKey(pemRepresentation: publicKey.pemRepresentation)
        XCTAssertEqual(publicFromPEM.rawRepresentation, publicKey.rawRepresentation)
        XCTAssertTrue(publicKey.pemRepresentation.hasPrefix("-----BEGIN PUBLIC KEY-----"))
    }

    func testMLKEM1024KnownAnswers() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLKEM is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        let seed = Data((0..<64).map { UInt8($0) })

        let fromSeed = try MLKEM1024.PrivateKey(pemRepresentation: PostQuantumDERVectors.mlkem1024Seed)
        XCTAssertEqual(fromSeed.seedRepresentation, seed)
        // We export the seed form, so the RFC example must be reproduced byte for byte.
        XCTAssertEqual(fromSeed.pemRepresentation, PostQuantumDERVectors.mlkem1024Seed.pemNormalized)

        let fromBoth = try MLKEM1024.PrivateKey(pemRepresentation: PostQuantumDERVectors.mlkem1024Both)
        XCTAssertEqual(fromBoth.seedRepresentation, seed)

        let publicKey = try MLKEM1024.PublicKey(pemRepresentation: PostQuantumDERVectors.mlkem1024Public)
        XCTAssertEqual(publicKey.pemRepresentation, PostQuantumDERVectors.mlkem1024Public.pemNormalized)
        XCTAssertEqual(publicKey.rawRepresentation, fromSeed.publicKey.rawRepresentation)
    }

    func testMLKEM1024RejectsInvalidInput() throws {
        guard #available(iOS 19.0, macOS 16.0, watchOS 12.0, tvOS 19.0, visionOS 3.0, *) else {
            throw XCTSkip("MLKEM is only available on iOS 19.0+, macOS 16.0+, watchOS 12.0+, tvOS 19.0+, visionOS 3.0+")
        }
        // Keys for a different parameter set (different OID) are rejected.
        XCTAssertThrowsError(try MLKEM1024.PrivateKey(pemRepresentation: PostQuantumDERVectors.mlkem768Seed))
        XCTAssertThrowsError(try MLKEM1024.PrivateKey(pemRepresentation: PostQuantumDERVectors.mlkem768Both))
        XCTAssertThrowsError(try MLKEM1024.PublicKey(pemRepresentation: PostQuantumDERVectors.mlkem768Public))

        // Wrong PEM labels.
        XCTAssertThrowsError(try MLKEM1024.PrivateKey(pemRepresentation: PostQuantumDERVectors.mlkem1024Public))
        XCTAssertThrowsError(try MLKEM1024.PublicKey(pemRepresentation: PostQuantumDERVectors.mlkem1024Seed))

        // A seed that is one byte too short.
        var shortSeed = try ASN1TestHelpers.der(fromPEM: PostQuantumDERVectors.mlkem1024Seed)
        shortSeed.removeLast()
        shortSeed[1] -= 1
        shortSeed[19] -= 1
        shortSeed[21] -= 1
        XCTAssertThrowsError(try MLKEM1024.PrivateKey(derRepresentation: shortSeed))

        // The OID of a different parameter set with this parameter set's key bytes.
        var wrongOID = try ASN1TestHelpers.der(fromPEM: PostQuantumDERVectors.mlkem1024Public)
        wrongOID[16] = try ASN1TestHelpers.der(fromPEM: PostQuantumDERVectors.mlkem768Public)[16]
        XCTAssertThrowsError(try MLKEM1024.PublicKey(derRepresentation: wrongOID))

        // Garbage.
        XCTAssertThrowsError(try MLKEM1024.PrivateKey(derRepresentation: [0x01, 0x02, 0x03]))
        XCTAssertThrowsError(try MLKEM1024.PublicKey(derRepresentation: [0x01, 0x02, 0x03]))
    }
}

private enum ASN1TestHelpers {
    static func der(fromPEM pem: String) throws -> [UInt8] {
        [UInt8](try ASN1.PEMDocument(pemString: pem).derBytes)
    }
}

extension String {
    /// The vectors are indented in source; this normalises them to what `pemRepresentation` produces.
    fileprivate var pemNormalized: String {
        (try? ASN1.PEMDocument(pemString: self).pemString) ?? self
    }
}

#endif
