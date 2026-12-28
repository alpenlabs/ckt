//! v5c Reader - Triple-buffered io_uring with Arc-sharing support
//!
//! Provides zero-copy block distribution for parallel garbling workloads.
//! Uses proven v5b triple-buffer architecture for 6.5+ GB/s throughput.

use std::io::{Error, ErrorKind, Read, Result};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::thread;

use blake3::Hasher;
use cynosure::site_d::triplebuffer::{
    AlignedBuffer, TripleBufReader, TripleBufWriter, triple_buffer_aligned,
};
use kanal::{AsyncReceiver, AsyncSender, bounded_async};
use monoio::{FusionDriver, select};

use super::chunk::Chunk;
use crate::v5::c::{
    ALIGNMENT, BLOCK_SIZE, GATES_PER_BLOCK, HEADER_SIZE, HeaderV5c, OUTPUT_ENTRY_SIZE, padded_size,
};
use crate::v5::io_util::{
    IoErrorSlot, ReadExactOutcome, next_triple_buf, read_exact_aligned, stop_requested,
    store_io_error, take_io_error,
};

// Triple-buffer geometry.
//
// cynosure 0.4/0.5 hardcoded these as `BUFFER_SIZE` / `BUFFER_ALIGN` in
// `site_d::triplebuffer`. In 0.6 the triple buffer became generic over its
// element type and the geometry is supplied by the caller, so we keep the same
// values here.

/// Capacity of each triple-buffer IO buffer, in bytes.
const BUFFER_SIZE: usize = 4 * 1024 * 1024;

/// Alignment of each triple-buffer IO buffer, in bytes. Reads in the aligned
/// region go through `O_DIRECT`, which requires the buffer address, the file
/// offset, and the length to all be multiples of this.
const BUFFER_ALIGN: usize = 4096;

/// Reader for v5c format files with triple-buffered io_uring
pub struct ReaderV5c {
    header: HeaderV5c,
    outputs: Vec<u32>,

    // Triple-buffered io_uring reader
    reader: TripleBufReader<u8>,
    stop_tx: Option<AsyncSender<()>>,
    io_done_rx: AsyncReceiver<()>,
    io_error: IoErrorSlot,
    io_failed: bool,
    io_jh: Option<thread::JoinHandle<()>>,

    // Current state
    cur_buf: Option<AlignedBuffer<u8>>,
    bytes_remaining: u64, // Always multiple of BLOCK_SIZE
}

impl ReaderV5c {
    /// Open a v5c file with triple-buffered io_uring
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut f = std::fs::OpenOptions::new().read(true).open(path.as_ref())?;
        let file_size = f.metadata()?.len();

        // Read and parse header (120 bytes)
        let mut hdr_bytes = [0u8; HEADER_SIZE];
        f.read_exact(&mut hdr_bytes)?;
        let header = HeaderV5c::from_bytes(&hdr_bytes)?;
        header
            .validate()
            .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;

        // Compute section offsets and validate against file_size BEFORE allocating outputs buffer.
        let outputs_offset = ALIGNMENT as u64;
        let outputs_bytes_u64 = header
            .num_outputs
            .checked_mul(OUTPUT_ENTRY_SIZE as u64)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "outputs length overflow"))?;
        let outputs_padded_u64 = outputs_bytes_u64
            .div_ceil(ALIGNMENT as u64)
            .checked_mul(ALIGNMENT as u64)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "outputs padded length overflow"))?;
        let gate_region_start = outputs_offset
            .checked_add(outputs_padded_u64)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "gate region start overflow"))?;
        let gate_region_end = file_size;
        let gate_region_bytes =
            gate_region_end
                .checked_sub(gate_region_start)
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::InvalidData,
                        "file truncated before outputs boundary",
                    )
                })?;

        // Validate exact gate region length against header.total_blocks() * BLOCK_SIZE
        // so files truncated by whole 256 KiB blocks fail closed at open().
        let expected_blocks = header
            .try_total_blocks()
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "total gate count overflow"))?;
        let expected_gate_region_bytes = expected_blocks
            .checked_mul(BLOCK_SIZE as u64)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "gate region length overflow"))?;
        if gate_region_bytes != expected_gate_region_bytes {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "gate region size mismatch: expected {} bytes ({} blocks), found {} bytes",
                    expected_gate_region_bytes, expected_blocks, gate_region_bytes
                ),
            ));
        }

        let outputs_bytes_len = usize::try_from(outputs_bytes_u64)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "outputs length exceeds usize"))?;

        // Read outputs
        use std::io::Seek;
        f.seek(std::io::SeekFrom::Start(outputs_offset))?;
        let mut outputs_raw = vec![0u8; outputs_bytes_len];
        if outputs_bytes_len > 0 {
            f.read_exact(&mut outputs_raw)?;
        }
        let outputs = decode_outputs_le32(&outputs_raw)?;

        // Validate outputs against scratch space
        let scratch_space = header.scratch_space;
        for (i, &addr) in outputs.iter().enumerate() {
            if addr as u64 >= scratch_space {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    format!(
                        "Output {} address {} exceeds scratch_space {}",
                        i, addr, scratch_space
                    ),
                ));
            }
        }

        // O_DIRECT alignment
        let aligned_mask = (BUFFER_ALIGN as u64) - 1;
        let aligned_start = gate_region_start & !aligned_mask;
        let aligned_end = gate_region_end & !aligned_mask;
        let tail_len = (gate_region_end - aligned_end) as usize;

        // Spawn I/O thread with triple buffer
        let (mut writer, reader, writer_buf) =
            triple_buffer_aligned::<u8>(BUFFER_SIZE, BUFFER_ALIGN);
        let (stop_tx, stop_rx) = bounded_async(1);
        let (io_done_tx, io_done_rx) = bounded_async::<()>(1);
        let io_error: IoErrorSlot = Arc::new(Mutex::new(None));
        let io_error_thread = Arc::clone(&io_error);
        let path_buf = path.as_ref().to_path_buf();

        let jh = thread::spawn(move || {
            // Dropped only after any terminal error is stored in `io_error_thread`.
            let _done_guard = io_done_tx;
            if let Err(e) = io_thread_run(
                path_buf,
                aligned_start,
                aligned_end,
                tail_len,
                &mut writer,
                stop_rx,
                writer_buf,
            ) {
                store_io_error(&io_error_thread, e);
            }
        });

        Ok(Self {
            header,
            outputs,
            reader,
            stop_tx: Some(stop_tx),
            io_done_rx,
            io_error,
            io_failed: false,
            io_jh: Some(jh),
            cur_buf: None,
            bytes_remaining: gate_region_bytes,
        })
    }

    /// Returns the next chunk of blocks that we can iterate over.
    pub async fn next_blocks_chunk(&mut self) -> Result<Option<Chunk<'_>>> {
        let Some((buf, num_blocks)) = self.next_blocks_ref().await? else {
            return Ok(None);
        };

        // SAFETY: `next_blocks_ref` returns values constructed properly.
        let chunk = unsafe { Chunk::from_blocks_buf(buf, num_blocks) };
        Ok(Some(chunk))
    }

    /// Get a zero-copy reference to the next 4 MiB buffer from the triple-buffer reader
    ///
    /// Returns a reference to the internal aligned buffer along with the number of valid blocks.
    /// The buffer remains valid until the next call to `next_blocks_ref()` or `read_blocks()`.
    ///
    /// # Returns
    /// * `Ok(Some((&[u8], usize)))` - Buffer reference and number of valid blocks (1-16)
    /// * `Ok(None)` - No more data
    /// * `Err(_)` - I/O error
    ///
    /// # Example
    /// ```ignore
    /// while let Some((buffer, num_blocks)) = reader.next_blocks_ref().await? {
    ///     let blocks = unsafe { &*(buffer.as_ptr() as *const [Block; 16]) };
    ///     // Process blocks[0..num_blocks]
    /// }
    /// ```
    pub(crate) async fn next_blocks_ref(&mut self) -> Result<Option<(&[u8], usize)>> {
        if self.bytes_remaining == 0 {
            if let Some(err) = take_io_error(&self.io_error) {
                self.io_failed = true;
                return Err(err);
            }
            return Ok(None);
        }

        // Get next buffer from triple-buffer reader, propagating any I/O thread error.
        let aligned_buf = next_triple_buf(
            &mut self.reader,
            &mut self.cur_buf,
            &self.io_done_rx,
            &self.io_error,
            &mut self.io_failed,
        )
        .await?;

        // Calculate number of valid blocks based on bytes_remaining
        let blocks_in_buffer = 16;
        let buffer_size = aligned_buf.len() as u64;
        let valid_bytes = self.bytes_remaining.min(buffer_size);
        let valid_blocks = (valid_bytes / BLOCK_SIZE as u64) as usize;

        let num_blocks = valid_blocks.min(blocks_in_buffer);

        // Update bytes_remaining
        let bytes_consumed = (num_blocks as u64)
            .checked_mul(BLOCK_SIZE as u64)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "bytes consumed overflow"))?;
        self.bytes_remaining = self
            .bytes_remaining
            .checked_sub(bytes_consumed)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidData,
                    "bytes_consumed exceeds bytes_remaining",
                )
            })?;

        // Store buffer and return reference
        self.cur_buf = Some(aligned_buf);
        let buf_ref = self.cur_buf.as_ref().unwrap().as_ref();

        Ok(Some((buf_ref, num_blocks)))
    }

    /// Read up to 4 MiB of blocks into the provided buffer
    ///
    /// Returns the number of valid blocks read (0 if no more data).
    /// Buffer must be at least 4 MiB (16 × 256 KiB blocks).
    ///
    /// # Arguments
    /// * `buffer` - Mutable slice to fill with block data (must be >= 4 MiB)
    ///
    /// # Returns
    /// * `Ok(n)` - Number of valid blocks read (0 means no more data)
    /// * `Err(_)` - I/O error or buffer too small
    #[cfg(test)]
    pub(crate) async fn read_blocks(&mut self, buffer: &mut [u8]) -> Result<usize> {
        if self.bytes_remaining == 0 {
            if let Some(err) = take_io_error(&self.io_error) {
                self.io_failed = true;
                return Err(err);
            }
            return Ok(0);
        }

        // Buffer should be at least 4 MiB for optimal performance
        if buffer.len() < BLOCK_SIZE * 16 {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "buffer must be at least 4 MiB (16 blocks)",
            ));
        }

        // Get next buffer from triple-buffer reader, propagating any I/O thread error.
        let aligned_buf = next_triple_buf(
            &mut self.reader,
            &mut self.cur_buf,
            &self.io_done_rx,
            &self.io_error,
            &mut self.io_failed,
        )
        .await?;

        // Calculate number of valid blocks based on bytes_remaining
        let blocks_in_buffer = 16;
        let buffer_size = aligned_buf.len() as u64;
        let valid_bytes = self.bytes_remaining.min(buffer_size);
        let valid_blocks = (valid_bytes / BLOCK_SIZE as u64) as usize;

        let num_blocks = valid_blocks.min(blocks_in_buffer);

        // Copy data into provided buffer
        let copy_len = aligned_buf.len().min(buffer.len());
        buffer[..copy_len].copy_from_slice(&aligned_buf[..copy_len]);

        // Return AlignedBuffer back to triple buffer
        self.cur_buf = Some(aligned_buf);

        // Update bytes_remaining
        let bytes_consumed = (num_blocks as u64)
            .checked_mul(BLOCK_SIZE as u64)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "bytes consumed overflow"))?;
        self.bytes_remaining = self
            .bytes_remaining
            .checked_sub(bytes_consumed)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidData,
                    "bytes_consumed exceeds bytes_remaining",
                )
            })?;

        Ok(num_blocks)
    }

    /// Get the header
    pub fn header(&self) -> &HeaderV5c {
        &self.header
    }

    /// Get outputs as a slice
    pub fn outputs(&self) -> &[u32] {
        &self.outputs
    }
}

impl Drop for ReaderV5c {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.as_sync().send(());
        }
        if let Some(jh) = self.io_jh.take() {
            let _ = jh.join();
        }
    }
}

/// Decode outputs from 4-byte little-endian u32 entries
fn decode_outputs_le32(bytes: &[u8]) -> Result<Vec<u32>> {
    if !bytes.len().is_multiple_of(4) {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "outputs length not multiple of 4",
        ));
    }
    let n = bytes.len() / 4;
    let mut v = Vec::with_capacity(n);
    for i in 0..n {
        let base = i * 4;
        let val = u32::from_le_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]);
        v.push(val);
    }
    Ok(v)
}

/// Verify the checksum of a v5c file
///
/// Hash order (spec): gate_blocks || outputs || header (skip checksum field only)
pub async fn verify_v5c_checksum(path: impl AsRef<Path>) -> Result<bool> {
    let file_size = std::fs::metadata(path.as_ref())?.len();

    // Open file
    let mut opts = monoio::fs::OpenOptions::new();
    opts.read(true);
    let file = opts.open(path.as_ref()).await?;

    // Read header
    let (res, header_vec) = file.read_exact_at(vec![0u8; HEADER_SIZE], 0).await;
    res?;
    let header_arr: [u8; HEADER_SIZE] = header_vec
        .as_slice()
        .try_into()
        .map_err(|_| Error::new(ErrorKind::InvalidData, "header size mismatch"))?;
    let hdr = HeaderV5c::from_bytes(&header_arr)?;
    hdr.validate()
        .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;

    let file_checksum = &header_arr[42..74];

    let outputs_bytes_u64 = hdr
        .num_outputs
        .checked_mul(OUTPUT_ENTRY_SIZE as u64)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "outputs length overflow"))?;
    let outputs_padded_u64 = outputs_bytes_u64
        .div_ceil(ALIGNMENT as u64)
        .checked_mul(ALIGNMENT as u64)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "outputs padded length overflow"))?;
    let gate_region_start = (ALIGNMENT as u64)
        .checked_add(outputs_padded_u64)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "gate region start overflow"))?;
    let total_gates = hdr
        .try_total_gates()
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "total gate count overflow"))?;
    let total_blocks = hdr
        .try_total_blocks()
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "total gate count overflow"))?;
    let expected_gate_region = total_blocks
        .checked_mul(BLOCK_SIZE as u64)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "gate region length overflow"))?;
    let expected_file_size = gate_region_start
        .checked_add(expected_gate_region)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "expected file size overflow"))?;
    if file_size != expected_file_size {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!(
                "v5c file size mismatch: expected {expected_file_size} bytes, found {file_size} bytes"
            ),
        ));
    }

    let outputs_len = usize::try_from(outputs_bytes_u64)
        .map_err(|_| Error::new(ErrorKind::InvalidData, "outputs length exceeds usize"))?;

    let mut hasher = Hasher::new();

    // 1. Hash all gate blocks (full 256 KiB blocks including all padding)
    let num_full_blocks = total_gates / GATES_PER_BLOCK as u64;
    let partial_gates = (total_gates % GATES_PER_BLOCK as u64) as usize;

    let mut block_offset = gate_region_start;

    // Hash full blocks
    for _ in 0..num_full_blocks {
        let (res, block_bytes) = file
            .read_exact_at(vec![0u8; BLOCK_SIZE], block_offset)
            .await;
        res?;

        // Hash full 256 KiB block (including padding)
        hasher.update(&block_bytes);

        block_offset += BLOCK_SIZE as u64;
    }

    // Hash partial block if present (full 256 KiB including padding)
    if partial_gates > 0 {
        let (res, block_bytes) = file
            .read_exact_at(vec![0u8; BLOCK_SIZE], block_offset)
            .await;
        res?;

        // Hash full block including padding
        hasher.update(&block_bytes);
    }

    // 2. Hash outputs section (WITH padding to 256 KiB boundary)
    let outputs_padded_size = padded_size(outputs_len);
    if outputs_padded_size > 0 {
        let (res, outputs_padded) = file
            .read_exact_at(vec![0u8; outputs_padded_size], ALIGNMENT as u64)
            .await;
        res?;
        hasher.update(&outputs_padded);
    }

    // 3. Hash header: before checksum (0-42) + after checksum (74-120) + padding to 256 KiB
    hasher.update(&header_arr[0..42]); // magic, version, format_type, nkas, memo
    // Skip checksum field (bytes 42-74)
    hasher.update(&header_arr[74..HEADER_SIZE]); // all metadata fields
    // Hash header padding (120 bytes to 256 KiB)
    let header_padding = vec![0u8; ALIGNMENT - HEADER_SIZE];
    hasher.update(&header_padding);

    let computed = hasher.finalize();
    Ok(computed.as_bytes() == file_checksum)
}

/// I/O thread for triple-buffered reading (reused from v5b pattern)
fn io_thread_run(
    path: PathBuf,
    aligned_start: u64,
    aligned_end: u64,
    tail_len: usize,
    writer: &mut TripleBufWriter<u8>,
    stop_rx: AsyncReceiver<()>,
    write_buf: AlignedBuffer<u8>,
) -> Result<()> {
    monoio::RuntimeBuilder::<FusionDriver>::new()
        .enable_timer()
        .build()?
        .block_on(async move {
            let mut stop_rx = pin!(stop_rx);

            async fn publish_until_stop(
                writer: &mut TripleBufWriter<u8>,
                buf: AlignedBuffer<u8>,
                stop: &mut AsyncReceiver<()>,
            ) -> Option<AlignedBuffer<u8>> {
                select! {
                    _ = stop.recv() => None,
                    next = writer.publish(buf) => Some(next),
                }
            }

            // Try O_DIRECT
            #[cfg(target_os = "linux")]
            let direct_align = Some(BUFFER_ALIGN);
            #[cfg(not(target_os = "linux"))]
            let direct_align = None;

            let direct = {
                let mut opts = monoio::fs::OpenOptions::new();
                opts.read(true);
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.custom_flags(libc::O_DIRECT);
                }
                opts.open(&path).await.ok()
            };

            if let Some(file) = direct {
                let mut off = aligned_start;
                let mut buf = write_buf;
                let mut buffered_fallback: Option<monoio::fs::File> = None;
                while off < aligned_end {
                    let target_len = (aligned_end - off).min(buf.capacity() as u64) as usize;
                    let filled_buf = match read_exact_aligned(
                        &file,
                        Some(path.as_path()),
                        &mut buffered_fallback,
                        direct_align,
                        buf,
                        off,
                        target_len,
                        &stop_rx,
                        "EOF in O_DIRECT",
                    )
                    .await?
                    {
                        ReadExactOutcome::Filled(b) => b,
                        ReadExactOutcome::Stopped => return Ok(()),
                    };
                    off += target_len as u64;
                    if let Some(next) = publish_until_stop(writer, filled_buf, &mut stop_rx).await {
                        buf = next;
                    } else {
                        return Ok(());
                    }
                }
                if tail_len > 0 {
                    if stop_requested(&stop_rx) {
                        return Ok(());
                    }
                    if buffered_fallback.is_none() {
                        let mut opts = monoio::fs::OpenOptions::new();
                        opts.read(true);
                        buffered_fallback = Some(opts.open(&path).await?);
                    }
                    let tail = buffered_fallback
                        .as_ref()
                        .expect("buffered tail file initialized above");
                    let mut no_fallback = None;
                    let filled_buf = match read_exact_aligned(
                        tail,
                        None,
                        &mut no_fallback,
                        None,
                        buf,
                        aligned_end,
                        tail_len,
                        &stop_rx,
                        "EOF tail",
                    )
                    .await?
                    {
                        ReadExactOutcome::Filled(b) => b,
                        ReadExactOutcome::Stopped => return Ok(()),
                    };
                    let _ = publish_until_stop(writer, filled_buf, &mut stop_rx).await;
                }
                Ok(())
            } else {
                // Buffered fallback
                let mut opts = monoio::fs::OpenOptions::new();
                opts.read(true);
                let file = opts.open(&path).await?;
                let mut off = aligned_start;
                let end = aligned_end + tail_len as u64;
                let mut buf = write_buf;
                let mut no_fallback = None;
                while off < end {
                    let target_len = (end - off).min(buf.capacity() as u64) as usize;
                    let filled_buf = match read_exact_aligned(
                        &file,
                        None,
                        &mut no_fallback,
                        None,
                        buf,
                        off,
                        target_len,
                        &stop_rx,
                        "EOF fallback",
                    )
                    .await?
                    {
                        ReadExactOutcome::Filled(b) => b,
                        ReadExactOutcome::Stopped => return Ok(()),
                    };
                    off += target_len as u64;
                    if let Some(next) = publish_until_stop(writer, filled_buf, &mut stop_rx).await {
                        buf = next;
                    } else {
                        return Ok(());
                    }
                }
                Ok(())
            }
        })
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::GateType;
    use crate::v5::c::GateV5c;
    use crate::v5::c::writer::WriterV5c;

    #[monoio::test]
    async fn io_thread_unexpected_eof_propagates_as_error_not_silent_eof() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("truncated_v5c.ckt");

        // Create a valid v5c file, then extend its sparse length to 5 × 4 MiB chunks
        // (larger than the 3-buffer pipeline) so open() expects 5 chunks.
        let mut writer = WriterV5c::new(&path, 2, 1, [0u8; 32])
            .await
            .expect("create v5c");
        writer
            .write_gate(GateV5c::new(2, 3, 4), GateType::XOR)
            .await
            .expect("write gate");
        writer.finalize(16, vec![4]).await.expect("finalize v5c");

        let gate_region_start = (2 * ALIGNMENT) as u64;
        let five_chunks = 5 * (BUFFER_SIZE as u64);
        let five_chunk_blocks = five_chunks / (BLOCK_SIZE as u64);

        // Update header gate count to match the 5-chunk (80-block) sparse extension so open() succeeds.
        let mut hdr_bytes = [0u8; HEADER_SIZE];
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .expect("open for header patch");
            f.read_exact(&mut hdr_bytes).expect("read header");
            let mut hdr = HeaderV5c::from_bytes(&hdr_bytes).expect("parse header");
            hdr.xor_gates = five_chunk_blocks * (GATES_PER_BLOCK as u64);
            hdr.and_gates = 0;
            use std::io::Seek;
            f.seek(std::io::SeekFrom::Start(0)).expect("seek start");
            f.write_all(&hdr.to_bytes()).expect("write patched header");
            f.set_len(gate_region_start + five_chunks)
                .expect("extend sparse v5c");
        }

        let mut reader = ReaderV5c::open(&path).expect("open extended v5c");

        // Truncate the gate region down to 0 bytes so the background I/O thread
        // deterministically encounters UnexpectedEof before all 5 chunks can be read.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open for truncate")
            .set_len(gate_region_start)
            .expect("truncate v5c");

        let err = loop {
            match reader.next_blocks_chunk().await {
                Ok(Some(_)) => continue,
                Ok(None) => panic!("reader returned silent Ok(None) instead of I/O error"),
                Err(e) => break e,
            }
        };

        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[test]
    fn open_rejects_overflowing_header_gates_without_panic() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("overflow_gates.v5c");

        let mut hdr = HeaderV5c::new();
        hdr.xor_gates = u64::MAX;
        hdr.and_gates = 1;
        std::fs::write(&path, hdr.to_bytes()).expect("write corrupt header");

        let err = match ReaderV5c::open(&path) {
            Ok(_) => panic!("overflowing gate counts must fail without panicking"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[monoio::test]
    async fn open_and_verify_reject_huge_num_outputs_on_120_byte_file_without_oom() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("huge_outputs_120b.v5c");

        // 10 billion outputs claims 40 GB of output bytes inside a 120-byte file.
        let mut hdr = HeaderV5c::new();
        hdr.primary_inputs = 10_000_000_000;
        hdr.num_outputs = 10_000_000_000;
        hdr.scratch_space = 16;
        assert!(hdr.validate().is_ok());
        std::fs::write(&path, hdr.to_bytes()).expect("write 120-byte file");

        let open_err = match ReaderV5c::open(&path) {
            Ok(_) => panic!("huge num_outputs on 120-byte file must fail before allocating"),
            Err(e) => e,
        };
        assert_eq!(open_err.kind(), ErrorKind::InvalidData);

        let verify_err = verify_v5c_checksum(&path)
            .await
            .expect_err("verify_v5c_checksum must reject huge num_outputs before allocating");
        assert_eq!(verify_err.kind(), ErrorKind::InvalidData);
    }

    #[monoio::test]
    async fn open_rejects_v5c_truncated_by_one_whole_block() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("missing_one_block.v5c");

        // Write 2 blocks (GATES_PER_BLOCK + 10 gates).
        let mut writer = WriterV5c::new(&path, 2, 1, [0u8; 32])
            .await
            .expect("create v5c");
        for _ in 0..(GATES_PER_BLOCK + 10) {
            writer
                .write_gate(GateV5c::new(2, 3, 4), GateType::XOR)
                .await
                .expect("write gate");
        }
        writer.finalize(16, vec![4]).await.expect("finalize v5c");

        let full_len = std::fs::metadata(&path).expect("metadata").len();
        assert_eq!(full_len, (2 * ALIGNMENT + 2 * BLOCK_SIZE) as u64);

        // Truncate by exactly 1 full 256 KiB block.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open for truncate")
            .set_len(full_len - BLOCK_SIZE as u64)
            .expect("truncate by one block");

        let err = match ReaderV5c::open(&path) {
            Ok(_) => panic!("v5c truncated by one whole block must fail closed at open()"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }
}
