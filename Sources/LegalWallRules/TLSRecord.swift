// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// The length of the first TLS record in a connection's first bytes, if they begin one: a
/// handshake record (the ClientHello), of TLS 1.0 to 1.3 by its header.
public enum TLSRecord {
    /// The longest record TLS allows, with its header.
    public static let most = 5 + 16_384 + 2048

    public static func firstLength(_ bytes: Data) -> Int? {
        guard bytes.count >= 5 else { return nil }
        let b = Array(bytes.prefix(5))
        guard b[0] == 0x16, b[1] == 0x03, b[2] <= 0x04 else { return nil }
        return 5 + (Int(b[3]) << 8 | Int(b[4]))
    }

    /// The 32 random bytes of a ClientHello at the start of a connection: after the record's header
    /// (5 bytes), the handshake's type (1, a ClientHello) and length (3) and the version (2). Nil
    /// unless the first record is a handshake one holding at least that much of a ClientHello.
    public static func helloRandom(_ bytes: Data) -> Data? {
        guard bytes.count >= 43 else { return nil }
        let b = Array(bytes.prefix(43))
        guard b[0] == 0x16, b[5] == 0x01, (Int(b[3]) << 8 | Int(b[4])) >= 38 else { return nil }
        return Data(b[11..<43])
    }
}
