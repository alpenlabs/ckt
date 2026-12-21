use std::cmp::Ordering;

use ckt_fmtv5_types::v5::a::MAX_WIRE_ID;

/// A 36-bit v5a wire ID stored in five little-endian bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompactWireId([u8; 5]);

impl CompactWireId {
    /// Pack a wire ID without truncation.
    ///
    /// # Panics
    /// Panics if the ID exceeds the v5a wire limit.
    pub fn from_u64(value: u64) -> Self {
        assert!(value <= MAX_WIRE_ID, "wire ID exceeds v5a limit");
        Self(value.to_le_bytes()[..5].try_into().unwrap())
    }

    /// Return the full v5a wire ID.
    pub fn to_u64(&self) -> u64 {
        let mut bytes = [0; 8];
        bytes[..5].copy_from_slice(&self.0);
        u64::from_le_bytes(bytes)
    }

    /// Return the five-byte encoding. The upper four bits are always zero.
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
    fn compact_ids_preserve_high_bits() {
        for id in [0, (1 << 34) - 1, 1 << 34, 1 << 35, MAX_WIRE_ID] {
            let packed = CompactWireId::from_u64(id);
            assert_eq!(packed.to_u64(), id);
            assert_eq!(packed.as_bytes(), &id.to_le_bytes()[..5]);
        }
    }

    #[test]
    #[should_panic(expected = "wire ID exceeds v5a limit")]
    fn compact_ids_reject_overflow() {
        CompactWireId::from_u64(1 << 36);
    }
}
