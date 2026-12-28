use std::fmt;
use std::io::{self, Error, ErrorKind};

use super::constants::*;

/// Typed validation error returned by [`HeaderV5c::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderV5cError {
    /// Header magic bytes did not match `"Zk2u"`.
    InvalidMagic { expected: [u8; 4], found: [u8; 4] },
    /// Header format version did not match the v5 version byte.
    InvalidVersion { expected: u8, found: u8 },
    /// Header format type did not match v5c (`0x02`).
    InvalidFormatType { expected: u8, found: u8 },
    /// Secondary magic bytes did not match `"nkas"`.
    InvalidNkas { expected: [u8; 4], found: [u8; 4] },
    /// Reserved bytes were non-zero.
    NonZeroReserved { found: [u8; 6] },
    /// `xor_gates + and_gates` overflowed `u64`.
    TotalGatesOverflow { xor_gates: u64, and_gates: u64 },
    /// `total_gates + primary_inputs` overflowed `u64`.
    TotalGatesPlusInputsOverflow {
        total_gates: u64,
        primary_inputs: u64,
    },
    /// `num_outputs` exceeded `total_gates + primary_inputs`.
    TooManyOutputs { num_outputs: u64, max_outputs: u64 },
    /// Padded outputs byte size overflowed `u64`.
    OutputsLengthOverflow { num_outputs: u64 },
    /// `total_blocks * BLOCK_SIZE` overflowed `u64`.
    GateRegionLengthOverflow { total_blocks: u64 },
    /// Total file size (`ALIGNMENT + outputs_padded + gate_region`) overflowed `u64`.
    FileSizeOverflow,
    /// `scratch_space` exceeded [`MAX_MEMORY_ADDRESS`].
    ScratchSpaceExceedsMax { scratch_space: u64, max: u64 },
}

impl fmt::Display for HeaderV5cError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, found } => {
                write!(
                    f,
                    "Invalid magic bytes: expected {expected:?}, got {found:?}"
                )
            }
            Self::InvalidVersion { expected, found } => {
                write!(f, "Invalid version: expected {expected}, got {found}")
            }
            Self::InvalidFormatType { expected, found } => {
                write!(f, "Invalid format type: expected {expected}, got {found}")
            }
            Self::InvalidNkas { expected, found } => {
                write!(
                    f,
                    "Invalid nkas bytes: expected {expected:?}, got {found:?}"
                )
            }
            Self::NonZeroReserved { found } => {
                write!(f, "Reserved2 field must be zero, got {found:?}")
            }
            Self::TotalGatesOverflow {
                xor_gates,
                and_gates,
            } => {
                write!(
                    f,
                    "Total gate count overflow: {xor_gates} + {and_gates} exceeds u64"
                )
            }
            Self::TotalGatesPlusInputsOverflow {
                total_gates,
                primary_inputs,
            } => {
                write!(
                    f,
                    "Total gates plus primary inputs overflow: {total_gates} + {primary_inputs} exceeds u64"
                )
            }
            Self::TooManyOutputs {
                num_outputs,
                max_outputs,
            } => {
                write!(
                    f,
                    "Too many outputs ({num_outputs}) for gate and input count ({max_outputs})"
                )
            }
            Self::OutputsLengthOverflow { num_outputs } => {
                write!(f, "Outputs byte length overflow for {num_outputs} outputs")
            }
            Self::GateRegionLengthOverflow { total_blocks } => {
                write!(
                    f,
                    "Gate region byte length overflow for {total_blocks} blocks"
                )
            }
            Self::FileSizeOverflow => write!(f, "Total v5c file size overflows u64"),
            Self::ScratchSpaceExceedsMax { scratch_space, max } => {
                write!(
                    f,
                    "Scratch space {scratch_space} exceeds maximum addressable memory {max}"
                )
            }
        }
    }
}

impl std::error::Error for HeaderV5cError {}

/// Header structure for v5c format (120 bytes)
///
/// The header is padded to 256 KiB in the file for alignment.
#[derive(Debug, Clone, Copy)]
pub struct HeaderV5c {
    // Identification (42 bytes)
    pub magic: [u8; 4],  // "Zk2u" (0x5A6B3275)
    pub version: u8,     // Always 0x06
    pub format_type: u8, // Always 0x02 for v5c
    pub nkas: [u8; 4],   // "nkas" (0x6E6B6173)
    pub memo: [u8; 32],  // Arbitrary memo data

    // Checksum (32 bytes)
    pub checksum: [u8; 32], // BLAKE3 hash

    // Circuit metadata (46 bytes)
    pub xor_gates: u64,      // Total XOR gates (little-endian)
    pub and_gates: u64,      // Total AND gates (little-endian)
    pub primary_inputs: u64, // Number of primary inputs
    pub scratch_space: u64,  // Maximum scratch space entries needed
    pub num_outputs: u64,    // Number of outputs
    pub reserved2: [u8; 6],  // Reserved for future use
}

impl HeaderV5c {
    /// Create a new header with default values
    pub fn new() -> Self {
        HeaderV5c {
            magic: MAGIC,
            version: VERSION,
            format_type: FORMAT_TYPE,
            nkas: NKAS,
            memo: [0; 32],
            checksum: [0; 32],
            xor_gates: 0,
            and_gates: 0,
            primary_inputs: 0,
            scratch_space: 0,
            num_outputs: 0,
            reserved2: [0; 6],
        }
    }

    /// Returns the total number of gates (`xor_gates + and_gates`), or `None` on overflow.
    pub fn try_total_gates(&self) -> Option<u64> {
        self.xor_gates.checked_add(self.and_gates)
    }

    /// Returns the total number of 256 KiB blocks (including any partial block), or `None` on overflow.
    pub fn try_total_blocks(&self) -> Option<u64> {
        Some(self.try_total_gates()?.div_ceil(GATES_PER_BLOCK as u64))
    }

    /// Get total number of gates.
    ///
    /// Validated headers (such as those returned by [`Self::from_bytes`]) are guaranteed not to overflow.
    pub fn total_gates(&self) -> u64 {
        self.try_total_gates().expect("total gate overflow")
    }

    /// Get the number of full blocks
    pub fn num_full_blocks(&self) -> u64 {
        self.total_gates() / GATES_PER_BLOCK as u64
    }

    /// Get the number of gates in the partial block (0 if none)
    pub fn partial_block_gates(&self) -> usize {
        (self.total_gates() % GATES_PER_BLOCK as u64) as usize
    }

    /// Get total number of blocks (including partial)
    pub fn total_blocks(&self) -> u64 {
        self.try_total_blocks().expect("total gate overflow")
    }

    /// Validate the header without panicking on corrupt or overflowing metadata fields.
    pub fn validate(&self) -> Result<(), HeaderV5cError> {
        // Check magic bytes
        if self.magic != MAGIC {
            return Err(HeaderV5cError::InvalidMagic {
                expected: MAGIC,
                found: self.magic,
            });
        }

        // Check version
        if self.version != VERSION {
            return Err(HeaderV5cError::InvalidVersion {
                expected: VERSION,
                found: self.version,
            });
        }

        // Check format type
        if self.format_type != FORMAT_TYPE {
            return Err(HeaderV5cError::InvalidFormatType {
                expected: FORMAT_TYPE,
                found: self.format_type,
            });
        }

        // Check nkas field
        if self.nkas != NKAS {
            return Err(HeaderV5cError::InvalidNkas {
                expected: NKAS,
                found: self.nkas,
            });
        }

        // Check reserved2 field
        if self.reserved2 != [0; 6] {
            return Err(HeaderV5cError::NonZeroReserved {
                found: self.reserved2,
            });
        }

        // Check for gate count overflow
        let total_gates = self
            .try_total_gates()
            .ok_or(HeaderV5cError::TotalGatesOverflow {
                xor_gates: self.xor_gates,
                and_gates: self.and_gates,
            })?;

        // Check number of outputs with overflow-safe addition
        let max_outputs = total_gates.checked_add(self.primary_inputs).ok_or(
            HeaderV5cError::TotalGatesPlusInputsOverflow {
                total_gates,
                primary_inputs: self.primary_inputs,
            },
        )?;
        if self.num_outputs > max_outputs {
            return Err(HeaderV5cError::TooManyOutputs {
                num_outputs: self.num_outputs,
                max_outputs,
            });
        }

        // Check outputs byte length and 256 KiB alignment padding
        let outputs_bytes = self
            .num_outputs
            .checked_mul(OUTPUT_ENTRY_SIZE as u64)
            .ok_or(HeaderV5cError::OutputsLengthOverflow {
                num_outputs: self.num_outputs,
            })?;
        let outputs_padded_bytes = outputs_bytes
            .div_ceil(ALIGNMENT as u64)
            .checked_mul(ALIGNMENT as u64)
            .ok_or(HeaderV5cError::OutputsLengthOverflow {
                num_outputs: self.num_outputs,
            })?;

        // Check gate region size (total_blocks * BLOCK_SIZE) and total file size
        let total_blocks = total_gates.div_ceil(GATES_PER_BLOCK as u64);
        let gate_region_bytes = total_blocks
            .checked_mul(BLOCK_SIZE as u64)
            .ok_or(HeaderV5cError::GateRegionLengthOverflow { total_blocks })?;
        (ALIGNMENT as u64)
            .checked_add(outputs_padded_bytes)
            .and_then(|n| n.checked_add(gate_region_bytes))
            .ok_or(HeaderV5cError::FileSizeOverflow)?;

        // Validate scratch space
        if self.scratch_space > MAX_MEMORY_ADDRESS {
            return Err(HeaderV5cError::ScratchSpaceExceedsMax {
                scratch_space: self.scratch_space,
                max: MAX_MEMORY_ADDRESS,
            });
        }

        Ok(())
    }

    /// Convert header to byte array for writing (packed format)
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut bytes = [0u8; HEADER_SIZE];
        let mut offset = 0;

        // magic (4 bytes)
        bytes[offset..offset + 4].copy_from_slice(&self.magic);
        offset += 4;

        // version (1 byte)
        bytes[offset] = self.version;
        offset += 1;

        // format_type (1 byte)
        bytes[offset] = self.format_type;
        offset += 1;

        // nkas (4 bytes)
        bytes[offset..offset + 4].copy_from_slice(&self.nkas);
        offset += 4;

        // memo (32 bytes)
        bytes[offset..offset + 32].copy_from_slice(&self.memo);
        offset += 32;

        // checksum (32 bytes)
        bytes[offset..offset + 32].copy_from_slice(&self.checksum);
        offset += 32;

        // xor_gates (8 bytes, little-endian)
        bytes[offset..offset + 8].copy_from_slice(&self.xor_gates.to_le_bytes());
        offset += 8;

        // and_gates (8 bytes, little-endian)
        bytes[offset..offset + 8].copy_from_slice(&self.and_gates.to_le_bytes());
        offset += 8;

        // primary_inputs (8 bytes, little-endian)
        bytes[offset..offset + 8].copy_from_slice(&self.primary_inputs.to_le_bytes());
        offset += 8;

        // scratch_space (8 bytes, little-endian)
        bytes[offset..offset + 8].copy_from_slice(&self.scratch_space.to_le_bytes());
        offset += 8;

        // num_outputs (8 bytes, little-endian)
        bytes[offset..offset + 8].copy_from_slice(&self.num_outputs.to_le_bytes());
        offset += 8;

        // reserved2 (6 bytes)
        bytes[offset..offset + 6].copy_from_slice(&self.reserved2);

        bytes
    }

    /// Create header from byte array (packed format)
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < HEADER_SIZE {
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                "insufficient bytes for header",
            ));
        }

        let mut offset = 0;

        // magic (4 bytes)
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[offset..offset + 4]);
        offset += 4;

        // version (1 byte)
        let version = bytes[offset];
        offset += 1;

        // format_type (1 byte)
        let format_type = bytes[offset];
        offset += 1;

        // nkas (4 bytes)
        let mut nkas = [0u8; 4];
        nkas.copy_from_slice(&bytes[offset..offset + 4]);
        offset += 4;

        // memo (32 bytes)
        let mut memo = [0u8; 32];
        memo.copy_from_slice(&bytes[offset..offset + 32]);
        offset += 32;

        // checksum (32 bytes)
        let mut checksum = [0u8; 32];
        checksum.copy_from_slice(&bytes[offset..offset + 32]);
        offset += 32;

        // xor_gates (8 bytes, little-endian)
        let xor_gates = u64::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]);
        offset += 8;

        // and_gates (8 bytes, little-endian)
        let and_gates = u64::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]);
        offset += 8;

        // primary_inputs (8 bytes, little-endian)
        let primary_inputs = u64::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]);
        offset += 8;

        // scratch_space (8 bytes, little-endian)
        let scratch_space = u64::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]);
        offset += 8;

        // num_outputs (8 bytes, little-endian)
        let num_outputs = u64::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]);
        offset += 8;

        // reserved2 (6 bytes)
        let mut reserved2 = [0u8; 6];
        reserved2.copy_from_slice(&bytes[offset..offset + 6]);

        let header = Self {
            magic,
            version,
            format_type,
            nkas,
            memo,
            checksum,
            xor_gates,
            and_gates,
            primary_inputs,
            scratch_space,
            num_outputs,
            reserved2,
        };

        header
            .validate()
            .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;

        Ok(header)
    }
}

impl Default for HeaderV5c {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_rejects_overflowing_gate_counts_without_panic() {
        let mut header = HeaderV5c::new();
        header.xor_gates = u64::MAX;
        header.and_gates = 1;
        assert_eq!(header.try_total_gates(), None);
        assert_eq!(header.try_total_blocks(), None);
        assert_eq!(
            header.validate(),
            Err(HeaderV5cError::TotalGatesOverflow {
                xor_gates: u64::MAX,
                and_gates: 1,
            })
        );

        let raw = header.to_bytes();
        let err = HeaderV5c::from_bytes(&raw).expect_err("from_bytes must reject overflow");
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn validate_rejects_total_gates_plus_inputs_overflow_without_panic() {
        let mut header = HeaderV5c::new();
        header.xor_gates = u64::MAX - 10;
        header.primary_inputs = 20;
        assert_eq!(
            header.validate(),
            Err(HeaderV5cError::TotalGatesPlusInputsOverflow {
                total_gates: u64::MAX - 10,
                primary_inputs: 20,
            })
        );
    }

    #[test]
    fn validate_rejects_gate_region_and_outputs_overflow_without_panic() {
        // Gate region (total_blocks * BLOCK_SIZE) overflow
        let mut gate_ovf = HeaderV5c::new();
        gate_ovf.xor_gates = u64::MAX / 2;
        assert!(matches!(
            gate_ovf.validate(),
            Err(HeaderV5cError::GateRegionLengthOverflow { .. })
        ));

        // Outputs byte length (num_outputs * 4) overflow
        let mut out_ovf = HeaderV5c::new();
        out_ovf.primary_inputs = u64::MAX / 2;
        out_ovf.num_outputs = u64::MAX / 2;
        assert_eq!(
            out_ovf.validate(),
            Err(HeaderV5cError::OutputsLengthOverflow {
                num_outputs: u64::MAX / 2,
            })
        );
    }
}
