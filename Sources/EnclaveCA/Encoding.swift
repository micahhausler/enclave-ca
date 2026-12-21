import Crypto
import Foundation
import SwiftASN1
import X509

func derBytes(_ cert: Certificate) throws -> [UInt8] {
    var s = DER.Serializer()
    try s.serialize(cert)
    return s.serializedBytes
}

public func hex<D: Sequence>(_ bytes: D) -> String where D.Element == UInt8 {
    bytes.map { String(format: "%02x", $0) }.joined()
}

/// Escapes control, format, and line-separator characters, so text from a file or a server stays on one line.
public func printable(_ text: String) -> String {
    text.unicodeScalars.map { c in
        switch c.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator: return c.escaped(asASCII: true)
        default: return String(c)
        }
    }.joined()
}

public func hexSHA256(_ data: Data) -> String {
    hex(SHA256.hash(data: data))
}
