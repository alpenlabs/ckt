use std::cmp::Ordering;
/// A compact 40-bit wire identifier stored in 5 bytes.
///
/// Wire IDs are used throughout the levelling algorithm to identify circuit wires.
/// The 40-bit representation (2^40 = ~1.1 trillion wires) matches the v5a wire ID width
/// while saving memory compared to 64-bit IDs.
///
/// # Bit Layout
/// - Bytes 0-4: the 40-bit value, little-endian
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompactWireId([u8; 5]);

impl CompactWireId {
    /// Creates a CompactWireId from a u64, keeping the low 40 bits.
    ///
    /// Values exceeding 40 bits (> 0xFF_FFFF_FFFF) are truncated.
    pub fn from_u64(value: u64) -> Self {
        debug_assert!(value <= 0xFF_FFFF_FFFF);
        let le = value.to_le_bytes();
        Self([le[0], le[1], le[2], le[3], le[4]])
    }

    /// Converts the CompactWireId back to a u64.
    ///
    /// The result is always in the range [0, 0xFF_FFFF_FFFF] (40 bits).
    pub fn to_u64(&self) -> u64 {
        let mut le = [0u8; 8];
        le[..5].copy_from_slice(&self.0);
        u64::from_le_bytes(le)
    }

    /// Returns a reference to the raw 5-byte representation.
    ///
    /// # Layout
    /// - Bytes 0-4: the 40-bit wire ID, little-endian
    pub fn as_bytes(&self) -> &[u8; 5] {
        &self.0
    }
}

impl Ord for CompactWireId {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        use core::cmp::Ordering::*;
        for i in (0..5).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Equal => continue,
                non_eq => return non_eq,
            }
        }
        Equal
    }
}

impl PartialOrd for CompactWireId {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Debug for CompactWireId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WireId({})", self.to_u64())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compact_wire_id_round_trips_40_bits() {
        for v in [0, 1, (1 << 34) - 1, 1 << 34, 30_325_167_409, (1 << 40) - 1] {
            assert_eq!(CompactWireId::from_u64(v).to_u64(), v);
        }
        #[cfg(not(debug_assertions))]
        assert_eq!(CompactWireId::from_u64(1 << 40).to_u64(), 0);
    }

    #[test]
    fn test_compact_wire_id_orders_by_value() {
        let ids = [0, 255, 1 << 32, 1 << 34, (1 << 34) + 1, (1 << 40) - 1];
        for w in ids.windows(2) {
            assert!(CompactWireId::from_u64(w[0]) < CompactWireId::from_u64(w[1]));
        }
    }
}
