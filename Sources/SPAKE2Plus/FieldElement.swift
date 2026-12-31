/// An element of the P-256 base field, in Montgomery form (R = 2^256), as four little-endian 64-bit limbs.
///
/// Every operation runs the same instructions whatever the values: no branch and no array index depends on a limb.
struct FieldElement: Sendable {
    var l0, l1, l2, l3: UInt64

    static let zero = FieldElement(l0: 0, l1: 0, l2: 0, l3: 0)
    /// R mod p.
    static let one = FieldElement(
        l0: 0x0000_0000_0000_0001, l1: 0xffff_ffff_0000_0000, l2: 0xffff_ffff_ffff_ffff, l3: 0x0000_0000_ffff_fffe)
    /// R² mod p, which converts into Montgomery form.
    private static let rSquared = FieldElement(
        l0: 0x0000_0000_0000_0003, l1: 0xffff_fffb_ffff_ffff, l2: 0xffff_ffff_ffff_fffe, l3: 0x0000_0004_ffff_fffd)

    private static let p0: UInt64 = 0xffff_ffff_ffff_ffff
    private static let p1: UInt64 = 0x0000_0000_ffff_ffff
    private static let p2: UInt64 = 0
    private static let p3: UInt64 = 0xffff_ffff_0000_0001

    init(l0: UInt64, l1: UInt64, l2: UInt64, l3: UInt64) {
        self.l0 = l0
        self.l1 = l1
        self.l2 = l2
        self.l3 = l3
    }

    /// Reads 32 big-endian bytes, or `nil` when they are not below p.
    init?(bigEndian bytes: some Collection<UInt8>) {
        guard bytes.count == 32 else { return nil }
        let raw = FieldElement(limbsOf: bytes)
        var borrow: UInt64 = 0
        _ = Self.subtract(raw.l0, Self.p0, &borrow)
        _ = Self.subtract(raw.l1, Self.p1, &borrow)
        _ = Self.subtract(raw.l2, Self.p2, &borrow)
        _ = Self.subtract(raw.l3, Self.p3, &borrow)
        guard borrow == 1 else { return nil }
        self = raw * Self.rSquared
    }

    private init(limbsOf bytes: some Collection<UInt8>) {
        var limbs: (UInt64, UInt64, UInt64, UInt64) = (0, 0, 0, 0)
        for byte in bytes {
            limbs.3 = limbs.3 << 8 | limbs.2 >> 56
            limbs.2 = limbs.2 << 8 | limbs.1 >> 56
            limbs.1 = limbs.1 << 8 | limbs.0 >> 56
            limbs.0 = limbs.0 << 8 | UInt64(byte)
        }
        self.init(l0: limbs.0, l1: limbs.1, l2: limbs.2, l3: limbs.3)
    }

    var bigEndianBytes: [UInt8] {
        // Multiplying by a plain 1 leaves Montgomery form.
        let plain = self * FieldElement(l0: 1, l1: 0, l2: 0, l3: 0)
        return [plain.l3, plain.l2, plain.l1, plain.l0].flatMap { limb in
            (0..<8).map { UInt8(truncatingIfNeeded: limb >> (56 - 8 * $0)) }
        }
    }

    var isZero: Bool { l0 | l1 | l2 | l3 == 0 }

    static func + (a: Self, b: Self) -> Self {
        var carry: UInt64 = 0
        let r0 = add(a.l0, b.l0, &carry)
        let r1 = add(a.l1, b.l1, &carry)
        let r2 = add(a.l2, b.l2, &carry)
        let r3 = add(a.l3, b.l3, &carry)
        return reduceOnce(r0, r1, r2, r3, carry)
    }

    static func - (a: Self, b: Self) -> Self {
        var borrow: UInt64 = 0
        let r0 = subtract(a.l0, b.l0, &borrow)
        let r1 = subtract(a.l1, b.l1, &borrow)
        let r2 = subtract(a.l2, b.l2, &borrow)
        let r3 = subtract(a.l3, b.l3, &borrow)
        // Adds p back when the subtraction went below zero.
        let mask = 0 &- borrow
        var carry: UInt64 = 0
        return FieldElement(
            l0: add(r0, p0 & mask, &carry), l1: add(r1, p1 & mask, &carry),
            l2: add(r2, p2 & mask, &carry), l3: add(r3, p3 & mask, &carry))
    }

    /// Montgomery multiplication: a·b·R⁻¹ mod p, interleaving one reduction step per limb of `b`.
    static func * (a: Self, b: Self) -> Self {
        var t0: UInt64 = 0
        var t1: UInt64 = 0
        var t2: UInt64 = 0
        var t3: UInt64 = 0
        var t4: UInt64 = 0
        var t5: UInt64 = 0

        @inline(__always) func step(_ limb: UInt64) {
            var carry: UInt64 = 0
            t0 = multiplyAdd(a.l0, limb, t0, &carry)
            t1 = multiplyAdd(a.l1, limb, t1, &carry)
            t2 = multiplyAdd(a.l2, limb, t2, &carry)
            t3 = multiplyAdd(a.l3, limb, t3, &carry)
            var top: UInt64 = 0
            t4 = add(t4, carry, &top)
            t5 = top

            // -p⁻¹ mod 2^64 is 1, so the reduction factor is the lowest limb itself.
            let m = t0
            carry = 0
            _ = multiplyAdd(m, p0, t0, &carry)
            t0 = multiplyAdd(m, p1, t1, &carry)
            t1 = multiplyAdd(m, p2, t2, &carry)
            t2 = multiplyAdd(m, p3, t3, &carry)
            top = 0
            t3 = add(t4, carry, &top)
            t4 = t5 &+ top
        }
        step(b.l0)
        step(b.l1)
        step(b.l2)
        step(b.l3)
        return reduceOnce(t0, t1, t2, t3, t4)
    }

    /// a^(p−2): Fermat inversion. The exponent is public.
    var inverse: Self {
        var result = Self.one
        for limb in [0xffff_ffff_0000_0001, 0, 0x0000_0000_ffff_ffff, 0xffff_ffff_ffff_fffd] as [UInt64] {
            for bit in (0..<64).reversed() {
                result = result * result
                if limb >> UInt64(bit) & 1 == 1 { result = result * self }
            }
        }
        return result
    }

    /// `b` when `mask` is all ones, `a` when it is zero.
    static func select(_ a: Self, _ b: Self, mask: UInt64) -> Self {
        FieldElement(
            l0: a.l0 ^ (mask & (a.l0 ^ b.l0)), l1: a.l1 ^ (mask & (a.l1 ^ b.l1)),
            l2: a.l2 ^ (mask & (a.l2 ^ b.l2)), l3: a.l3 ^ (mask & (a.l3 ^ b.l3)))
    }

    /// Subtracts p when the five-limb value is at least p. The value is below 2p.
    private static func reduceOnce(
        _ r0: UInt64, _ r1: UInt64, _ r2: UInt64, _ r3: UInt64, _ r4: UInt64
    ) -> Self {
        var borrow: UInt64 = 0
        let s0 = subtract(r0, p0, &borrow)
        let s1 = subtract(r1, p1, &borrow)
        let s2 = subtract(r2, p2, &borrow)
        let s3 = subtract(r3, p3, &borrow)
        _ = subtract(r4, 0, &borrow)
        return select(
            FieldElement(l0: s0, l1: s1, l2: s2, l3: s3), FieldElement(l0: r0, l1: r1, l2: r2, l3: r3),
            mask: 0 &- borrow)
    }

    @inline(__always)
    static func add(_ a: UInt64, _ b: UInt64, _ carry: inout UInt64) -> UInt64 {
        let (first, overflow1) = a.addingReportingOverflow(b)
        let (sum, overflow2) = first.addingReportingOverflow(carry)
        carry = UInt64(overflow1 ? 1 : 0) | UInt64(overflow2 ? 1 : 0)
        return sum
    }

    @inline(__always)
    static func subtract(_ a: UInt64, _ b: UInt64, _ borrow: inout UInt64) -> UInt64 {
        let (first, overflow1) = a.subtractingReportingOverflow(b)
        let (difference, overflow2) = first.subtractingReportingOverflow(borrow)
        borrow = UInt64(overflow1 ? 1 : 0) | UInt64(overflow2 ? 1 : 0)
        return difference
    }

    /// a·b + c + carry, which always fits in 128 bits.
    @inline(__always)
    private static func multiplyAdd(_ a: UInt64, _ b: UInt64, _ c: UInt64, _ carry: inout UInt64) -> UInt64 {
        var (high, low) = a.multipliedFullWidth(by: b)
        var overflow: UInt64 = 0
        low = add(low, c, &overflow)
        high = high &+ overflow
        overflow = 0
        low = add(low, carry, &overflow)
        carry = high &+ overflow
        return low
    }
}
