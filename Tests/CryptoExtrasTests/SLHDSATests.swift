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

import CryptoExtras
import Testing

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

@Suite("SLHDSA Tests")
struct SLHDSATests {
    @Test func keyGenerationSHA2() throws {
        let seed = Data(repeating: 0, count: 48)
        let expectedPublicKey = Data([
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0xbe, 0x6b, 0xd7, 0xe8, 0xe1, 0x98,
            0xea, 0xf6, 0x2d, 0x57, 0x2f, 0x13, 0xfc, 0x79, 0xf2, 0x6f,
        ])
        let expectedPrivateKey = Data([
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xbe, 0x6b, 0xd7, 0xe8, 0xe1, 0x98, 0xea,
            0xf6, 0x2d, 0x57, 0x2f, 0x13, 0xfc, 0x79, 0xf2, 0x6f,
        ])

        let privateKey = try SLHDSA.SHA2_128s.PrivateKey(seedRepresentation: seed)
        let publicKey = privateKey.publicKey

        #expect(privateKey.rawRepresentation == expectedPrivateKey)
        #expect(publicKey.rawRepresentation == expectedPublicKey)
    }

    @Test func keyGenerationSHAKE() throws {
        let seed = Data(repeating: 0, count: 96)
        let expectedPublicKey = Data([
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7d,
            0xb4, 0xc6, 0x2b, 0x72, 0xd7, 0x0a, 0xcf, 0x8b, 0x5e, 0xdb, 0x03,
            0x8c, 0x22, 0x2f, 0x68, 0x64, 0x17, 0xb0, 0x8b, 0x15, 0x12, 0xcb,
            0x4c, 0xa1, 0x22, 0x43, 0x90, 0xc8, 0x9b, 0x80, 0xcd,
        ])
        let expectedPrivateKey = Data([
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x7d, 0xb4, 0xc6, 0x2b, 0x72, 0xd7, 0x0a, 0xcf, 0x8b, 0x5e, 0xdb, 0x03,
            0x8c, 0x22, 0x2f, 0x68, 0x64, 0x17, 0xb0, 0x8b, 0x15, 0x12, 0xcb, 0x4c,
            0xa1, 0x22, 0x43, 0x90, 0xc8, 0x9b, 0x80, 0xcd,
        ])

        let privateKey = try SLHDSA.SHAKE_256f.PrivateKey(seedRepresentation: seed)
        let publicKey = privateKey.publicKey

        #expect(privateKey.rawRepresentation == expectedPrivateKey)
        #expect(publicKey.rawRepresentation == expectedPublicKey)
    }

    @Test func basicSignVerifySHA2() throws {
        let privateKey = SLHDSA.SHA2_128s.PrivateKey()
        let publicKey = privateKey.publicKey
        let message = Data("Hello, world!".utf8)

        let signature = try privateKey.signature(for: message)
        #expect(publicKey.isValidSignature(signature, for: message))
        #expect(!publicKey.isValidSignature(signature, for: message, context: [0]))
        #expect(!publicKey.isValidSignature(signature, for: message, context: Data(repeating: 0, count: 256)))

        let contextSignature = try privateKey.signature(for: message, context: [0])
        #expect(publicKey.isValidSignature(contextSignature, for: message, context: [0]))
    }

    @Test func basicSignVerifySHAKE() throws {
        let privateKey = SLHDSA.SHAKE_256f.PrivateKey()
        let publicKey = privateKey.publicKey
        let message = Data("Hello, world!".utf8)

        let signature = try privateKey.signature(for: message)
        #expect(publicKey.isValidSignature(signature, for: message))
        #expect(!publicKey.isValidSignature(signature, for: message, context: [0]))
        #expect(!publicKey.isValidSignature(signature, for: message, context: Data(repeating: 0, count: 256)))

        let contextSignature = try privateKey.signature(for: message, context: [0])
        #expect(publicKey.isValidSignature(contextSignature, for: message, context: [0]))
    }

    @Test func nistKeyGenerationSHA2() throws {
        try withNISTTestVectors(jsonFileName: "slhdsa_sha2_128s_keygen") { (testVector: NISTKeyGenTestVector) in
            let seed = try Data(hexString: testVector.seed)
            let expectedPublicKey = try SLHDSA.SHA2_128s.PublicKey(rawRepresentation: Data(hexString: testVector.pub))

            let privateKey = try SLHDSA.SHA2_128s.PrivateKey(seedRepresentation: seed)
            #expect(expectedPublicKey.rawRepresentation == privateKey.publicKey.rawRepresentation)
        }
    }

    @Test func nistKeyGenerationSHAKE() throws {
        try withNISTTestVectors(jsonFileName: "slhdsa_shake_256f_keygen") { (testVector: NISTKeyGenTestVector) in
            let seed = try Data(hexString: testVector.seed)
            let expectedPublicKey = try SLHDSA.SHAKE_256f.PublicKey(rawRepresentation: Data(hexString: testVector.pub))

            let privateKey = try SLHDSA.SHAKE_256f.PrivateKey(seedRepresentation: seed)
            #expect(expectedPublicKey.rawRepresentation == privateKey.publicKey.rawRepresentation)
        }
    }
}

extension SLHDSATests {
    fileprivate struct NISTKeyGenTestVector: Decodable {
        let seed: String
        let pub: String
        let priv: String
    }

    private struct NISTTestFile<Vector: Decodable>: Decodable {
        let testVectors: [Vector]
    }

    /// Executes a closure for each test vector in the specified NIST test JSON file.
    ///
    /// - Parameters:
    ///   - jsonFileName: The name of the JSON file containing the test vectors.
    ///   - file: The file path of the caller (default is the current file).
    ///   - line: The line number of the caller (default is the current line).
    ///   - testFunction: The closure to execute for each test vector, which receives a single test vector as its argument.
    fileprivate func withNISTTestVectors<Vector: Decodable>(
        jsonFileName: String,
        file: StaticString = #filePath,
        line: UInt = #line,
        testFunction: (Vector) throws -> Void
    ) throws {
        var fileURL = URL(fileURLWithPath: "\(#filePath)")
        for _ in 0..<2 {
            fileURL.deleteLastPathComponent()
        }
        fileURL = fileURL.appendingPathComponent("CryptoExtrasVectors", isDirectory: true)
        fileURL = fileURL.appendingPathComponent("\(jsonFileName).json", isDirectory: false)

        let data = try Data(contentsOf: fileURL)

        let testFile = try JSONDecoder().decode(NISTTestFile<Vector>.self, from: data)

        for vector in testFile.testVectors {
            try testFunction(vector)
        }
    }
}
