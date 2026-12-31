/// A point of P-256 in homogeneous projective coordinates (X : Y : Z).
///
/// CryptoKit and swift-crypto expose no point addition, which SPAKE2+ needs. The addition formula is the complete one
/// of Renes, Costello and Batina (2016, algorithm 4): it holds for doubling and for the point at infinity too, so no
/// branch depends on a secret.
struct P256Point: Sendable {
    var x, y, z: FieldElement

    static let infinity = P256Point(x: .zero, y: .one, z: .zero)

    private static let b = FieldElement(
        bigEndian: [
            0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
            0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
        ])!

    init(x: FieldElement, y: FieldElement, z: FieldElement) {
        self.x = x
        self.y = y
        self.z = z
    }

    /// Reads an uncompressed SEC 1 point (`04 ‖ x ‖ y`), or `nil` when it is malformed or not on the curve.
    init?(x963 bytes: [UInt8]) {
        guard bytes.count == 65, bytes[0] == 4,
            let x = FieldElement(bigEndian: bytes[1..<33]), let y = FieldElement(bigEndian: bytes[33..<65])
        else { return nil }
        let threeX = x + x + x
        guard (y * y - (x * x * x - threeX + Self.b)).isZero else { return nil }
        self.init(x: x, y: y, z: .one)
    }

    /// The uncompressed SEC 1 form, or `nil` for the point at infinity.
    var x963: [UInt8]? {
        guard !z.isZero else { return nil }
        let inverse = z.inverse
        return [4] + (x * inverse).bigEndianBytes + (y * inverse).bigEndianBytes
    }

    static prefix func - (point: Self) -> Self {
        P256Point(x: point.x, y: .zero - point.y, z: point.z)
    }

    static func + (p: Self, q: Self) -> Self {
        var t0 = p.x * q.x
        var t1 = p.y * q.y
        var t2 = p.z * q.z
        let t3 = (p.x + p.y) * (q.x + q.y) - (t0 + t1)
        let t4 = (p.y + p.z) * (q.y + q.z) - (t1 + t2)
        var y3 = (p.x + p.z) * (q.x + q.z) - (t0 + t2)
        var x3 = y3 - b * t2
        x3 = x3 + (x3 + x3)
        var z3 = t1 - x3
        x3 = t1 + x3
        y3 = b * y3
        t2 = t2 + t2 + t2
        y3 = y3 - t2 - t0
        y3 = y3 + y3 + y3
        t0 = t0 + t0 + t0 - t2
        t1 = t4 * y3
        t2 = t0 * y3
        y3 = x3 * z3 + t2
        x3 = t3 * x3 - t1
        z3 = z3 * t4 + t3 * t0
        return P256Point(x: x3, y: y3, z: z3)
    }

    /// Double-and-always-add over all 256 bits of a big-endian scalar.
    static func * (scalar: Scalar, point: Self) -> Self {
        var result = infinity
        for byte in scalar.bytes {
            for bit in (0..<8).reversed() {
                result = result + result
                let sum = result + point
                let mask = 0 &- UInt64(byte >> UInt8(bit) & 1)
                result = P256Point(
                    x: .select(result.x, sum.x, mask: mask), y: .select(result.y, sum.y, mask: mask),
                    z: .select(result.z, sum.z, mask: mask))
            }
        }
        return result
    }
}

/// An integer modulo the order of P-256, as 32 big-endian bytes.
struct Scalar: Hashable, Sendable {
    let bytes: [UInt8]

    private static let order: [UInt64] = [
        0xf3b9_cac2_fc63_2551, 0xbce6_faad_a717_9e84, 0xffff_ffff_ffff_ffff, 0xffff_ffff_0000_0000,
    ]

    /// Reduces a big-endian integer of any length modulo the order, one bit at a time. The time it takes depends on
    /// the length only.
    init(reducing input: some Collection<UInt8>) {
        var r: (UInt64, UInt64, UInt64, UInt64) = (0, 0, 0, 0)
        for byte in input {
            for bit in (0..<8).reversed() {
                let top = r.3 >> 63
                r.3 = r.3 << 1 | r.2 >> 63
                r.2 = r.2 << 1 | r.1 >> 63
                r.1 = r.1 << 1 | r.0 >> 63
                r.0 = r.0 << 1 | UInt64(byte >> UInt8(bit) & 1)
                var borrow: UInt64 = 0
                let s0 = FieldElement.subtract(r.0, Self.order[0], &borrow)
                let s1 = FieldElement.subtract(r.1, Self.order[1], &borrow)
                let s2 = FieldElement.subtract(r.2, Self.order[2], &borrow)
                let s3 = FieldElement.subtract(r.3, Self.order[3], &borrow)
                _ = FieldElement.subtract(top, 0, &borrow)
                let keep = 0 &- borrow
                r.0 = s0 ^ (keep & (s0 ^ r.0))
                r.1 = s1 ^ (keep & (s1 ^ r.1))
                r.2 = s2 ^ (keep & (s2 ^ r.2))
                r.3 = s3 ^ (keep & (s3 ^ r.3))
            }
        }
        bytes = [r.3, r.2, r.1, r.0].flatMap { limb in
            (0..<8).map { UInt8(truncatingIfNeeded: limb >> (56 - 8 * $0)) }
        }
    }

    /// Accepts exactly 32 bytes already below the order.
    init?(canonical input: [UInt8]) {
        guard input.count == 32 else { return nil }
        let reduced = Scalar(reducing: input)
        guard reduced.bytes == input else { return nil }
        self = reduced
    }

    var isZero: Bool { bytes.reduce(0, |) == 0 }
}
