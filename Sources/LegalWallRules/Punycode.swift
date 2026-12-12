// SPDX-License-Identifier: GPL-3.0-only
// Copyright © 2026 Yury Uvarov

import Foundation

/// Punycode (RFC 3492): a label of any script in letters, digits and hyphens, for names in IDNA.
enum Punycode {
    private static let base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700
    /// The longest code a label can carry: 63 bytes in a name, less the "xn--" before it.
    static let longest = 59

    public static func encode(_ label: String) -> String? {
        let input = label.unicodeScalars.map { Int($0.value) }
        // Each character takes at least one place in the code: a longer label names nothing.
        guard input.count <= longest else { return nil }
        var output = String(String.UnicodeScalarView(label.unicodeScalars.filter(\.isASCII)))
        let basic = output.count
        var handled = basic
        if basic > 0 { output.append("-") }
        var n = 128, delta = 0, bias = 72
        while handled < input.count {
            guard let m = input.filter({ $0 >= n }).min(), (m - n) <= (Int.max - delta) / (handled + 1) else { return nil }
            delta += (m - n) * (handled + 1)
            n = m
            for c in input {
                if c < n { delta += 1 }
                guard c == n else { continue }
                var q = delta, k = base
                while true {
                    let t = threshold(k, bias)
                    if q < t { break }
                    output.append(digit(t + (q - t) % (base - t)))
                    q = (q - t) / (base - t)
                    k += base
                }
                output.append(digit(q))
                bias = adapt(delta, handled + 1, first: handled == basic)
                delta = 0
                handled += 1
            }
            delta += 1
            n += 1
        }
        return output.count <= longest ? output : nil
    }

    public static func decode(_ code: String) -> String? {
        let chars = Array(code.unicodeScalars)
        guard chars.count <= longest else { return nil }
        let dash = chars.lastIndex(of: "-") ?? 0
        guard chars[..<dash].allSatisfy(\.isASCII) else { return nil }
        var output = chars[..<dash].map { Int($0.value) }
        var i = 0, n = 128, bias = 72
        var pos = dash > 0 ? dash + 1 : 0
        while pos < chars.count {
            let old = i
            var w = 1, k = base
            while true {
                guard pos < chars.count, let d = value(chars[pos]) else { return nil }
                pos += 1
                guard d <= (Int.max - i) / w else { return nil }
                i += d * w
                let t = threshold(k, bias)
                if d < t { break }
                // A label made to overflow (RFC 3492, 6.4) names nothing: no number here may wrap.
                let (next, overflow) = w.multipliedReportingOverflow(by: base - t)
                guard !overflow else { return nil }
                w = next
                k += base
            }
            bias = adapt(i - old, output.count + 1, first: old == 0)
            let step = i / (output.count + 1)
            guard step <= 0x10FFFF - n else { return nil }
            n += step
            i %= output.count + 1
            output.insert(n, at: i)
            i += 1
        }
        let scalars = output.compactMap(Unicode.Scalar.init)
        guard scalars.count == output.count else { return nil }
        return String(String.UnicodeScalarView(scalars))
    }

    private static func threshold(_ k: Int, _ bias: Int) -> Int { k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias) }

    private static func digit(_ d: Int) -> Character { Character(Unicode.Scalar(UInt8(d < 26 ? d + 97 : d + 22))) }

    private static func value(_ c: Unicode.Scalar) -> Int? {
        switch c.value {
        case 48...57: Int(c.value) - 22
        case 65...90: Int(c.value) - 65
        case 97...122: Int(c.value) - 97
        default: nil
        }
    }

    private static func adapt(_ delta: Int, _ points: Int, first: Bool) -> Int {
        var delta = first ? delta / damp : delta / 2
        delta += delta / points
        var k = 0
        while delta > ((base - tMin) * tMax) / 2 {
            delta /= base - tMin
            k += base
        }
        return k + (base - tMin + 1) * delta / (delta + skew)
    }
}
