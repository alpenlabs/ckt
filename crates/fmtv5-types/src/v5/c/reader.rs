//! v5c Reader - Triple-buffered io_uring with Arc-sharing support
//!
//! Provides zero-copy block distribution for parallel garbling workloads.
//! Uses proven v5b triple-buffer architecture for 6.5+ GB/s throughput.

use std::io::{Error, ErrorKind, Read, Result};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::thread;

use blake3::Hasher;
use cynosure::site_d::triplebuffer::{
    AlignedBuffer, TripleBufReader, TripleBufWriter, triple_buffer_aligned,
};
use kanal::{AsyncReceiver, AsyncSender, bounded_async};
use monoio::buf::{IoBufMut, SliceMut};
use monoio::{BufResult, FusionDriver, select};

use super::chunk::Chunk;
use crate::v5::c::{
    ALIGNMENT, BLOCK_SIZE, BLOCKS_PER_DISK_BUFFER, GATES_PER_BLOCK, HEADER_SIZE, HeaderV5c,
    padded_size,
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

// The consumer hands out whole blocks from each published buffer, so a full
// buffer must hold a whole number of blocks, and the gate region (which starts
// on an `ALIGNMENT` boundary) must start on an O_DIRECT boundary so the first
// buffer begins exactly at the first block.
const _: () = assert!(BUFFER_SIZE.is_multiple_of(BLOCK_SIZE));
const _: () = assert!(BUFFER_SIZE / BLOCK_SIZE == BLOCKS_PER_DISK_BUFFER);
const _: () = assert!(ALIGNMENT.is_multiple_of(BUFFER_ALIGN));

/// Reader for v5c format files with triple-buffered io_uring
pub struct ReaderV5c {
    header: HeaderV5c,
    outputs: Vec<u32>,

    // Triple-buffered io_uring reader
    reader: TripleBufReader<u8>,
    stop_tx: Option<AsyncSender<()>>,
    io_jh: Option<thread::JoinHandle<()>>,

    // Current state
    cur_buf: Option<AlignedBuffer<u8>>,
    bytes_remaining: u64, // Always multiple of BLOCK_SIZE
    /// Set once a published buffer failed validation. The stream position is
    /// then unknown, so every later call reports an error instead of data.
    stream_failed: bool,
}

impl ReaderV5c {
    /// Open a v5c file with triple-buffered io_uring
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut f = std::fs::OpenOptions::new().read(true).open(path.as_ref())?;

        // Read and parse header (120 bytes)
        let mut hdr_bytes = [0u8; HEADER_SIZE];
        f.read_exact(&mut hdr_bytes)?;
        let header = HeaderV5c::from_bytes(&hdr_bytes)?;
        header
            .validate()
            .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;

        // Calculate outputs section offset (header padded to 256 KiB)
        let outputs_offset = ALIGNMENT;
        let outputs_bytes_len = (header.num_outputs as usize)
            .checked_mul(4)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "outputs length overflow"))?;

        // Read outputs
        use std::io::Seek;
        f.seek(std::io::SeekFrom::Start(outputs_offset as u64))?;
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

        // Calculate gate region
        let file_metadata = f.metadata()?;
        let file_size = file_metadata.len();

        let outputs_padded_size = padded_size(outputs_bytes_len);
        let gate_region_start = ALIGNMENT as u64 + outputs_padded_size as u64;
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

        // Validate that gate region is multiple of BLOCK_SIZE
        if !gate_region_bytes.is_multiple_of(BLOCK_SIZE as u64) {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "gate region size is not a multiple of 256 KiB",
            ));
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
        let path_buf = path.as_ref().to_path_buf();

        let jh = thread::spawn(move || {
            if let Err(e) = io_thread_run(
                path_buf,
                aligned_start,
                aligned_end,
                tail_len,
                &mut writer,
                stop_rx,
                writer_buf,
            ) {
                eprintln!("v5c I/O thread error: {e}");
            }
        });

        Ok(Self {
            header,
            outputs,
            reader,
            stop_tx: Some(stop_tx),
            io_jh: Some(jh),
            cur_buf: None,
            bytes_remaining: gate_region_bytes,
            stream_failed: false,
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
            return Ok(None);
        }

        let num_blocks = self.advance_buffer().await?;
        let buf_ref = self.cur_buf.as_ref().unwrap().as_ref();

        Ok(Some((buf_ref, num_blocks)))
    }

    /// Takes the next published buffer from the I/O thread, stores it in
    /// `cur_buf`, and returns how many whole blocks it holds.
    ///
    /// Must only be called while `bytes_remaining > 0`.
    async fn advance_buffer(&mut self) -> Result<usize> {
        if self.stream_failed {
            return Err(stream_failed_error());
        }

        let prev_buf = self.cur_buf.take();
        let aligned_buf = self.reader.next(prev_buf).await;
        let buf_len = aligned_buf.len();
        // Keep the buffer even on error so it continues to circulate.
        self.cur_buf = Some(aligned_buf);

        let num_blocks = match whole_blocks_in_buffer(buf_len, self.bytes_remaining) {
            Ok(n) => n,
            Err(e) => {
                self.stream_failed = true;
                return Err(e);
            }
        };
        // Cannot underflow: `whole_blocks_in_buffer` never returns more
        // blocks than `bytes_remaining` covers.
        self.bytes_remaining -= (num_blocks * BLOCK_SIZE) as u64;
        Ok(num_blocks)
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
            return Ok(0);
        }

        // Buffer should be at least 4 MiB for optimal performance
        if buffer.len() < BLOCK_SIZE * 16 {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "buffer must be at least 4 MiB (16 blocks)",
            ));
        }

        let num_blocks = self.advance_buffer().await?;

        // Copy data into provided buffer
        let aligned_buf = self.cur_buf.as_ref().unwrap();
        let copy_len = aligned_buf.len().min(buffer.len());
        buffer[..copy_len].copy_from_slice(&aligned_buf[..copy_len]);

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

fn stream_failed_error() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "v5c gate stream is no longer block-aligned after an earlier error",
    )
}

/// Number of whole blocks the consumer may take from a published buffer of
/// `buf_len` bytes when `bytes_remaining` bytes of the gate region are left.
///
/// The consumer always resumes at the start of the next buffer, so a buffer
/// that is not the last one must contain only whole blocks. Any leftover bytes
/// would otherwise be skipped silently and every later block would be read at
/// the wrong offset; this returns an error instead.
fn whole_blocks_in_buffer(buf_len: usize, bytes_remaining: u64) -> Result<usize> {
    let valid_bytes = bytes_remaining.min(buf_len as u64);
    if valid_bytes == 0 {
        return Err(Error::new(
            ErrorKind::UnexpectedEof,
            format!("I/O thread published an empty buffer with {bytes_remaining} gate bytes left"),
        ));
    }
    if !valid_bytes.is_multiple_of(BLOCK_SIZE as u64) {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!(
                "I/O buffer of {buf_len} bytes is not a whole number of {BLOCK_SIZE}-byte blocks \
                 ({bytes_remaining} gate bytes left)"
            ),
        ));
    }
    let num_blocks = (valid_bytes / BLOCK_SIZE as u64) as usize;
    if num_blocks > BLOCKS_PER_DISK_BUFFER {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!(
                "I/O buffer of {buf_len} bytes holds more than {BLOCKS_PER_DISK_BUFFER} blocks"
            ),
        ));
    }
    Ok(num_blocks)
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

    let outputs_len = (hdr.num_outputs as usize)
        .checked_mul(4)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "outputs length overflow"))?;

    let mut hasher = Hasher::new();

    // 1. Hash all gate blocks (full 256 KiB blocks including all padding)
    let total_gates = hdr.total_gates();
    let num_full_blocks = total_gates / GATES_PER_BLOCK as u64;
    let partial_gates = (total_gates % GATES_PER_BLOCK as u64) as usize;

    let outputs_padded = padded_size(outputs_len);
    let mut block_offset = (ALIGNMENT + outputs_padded) as u64;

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

/// Whether the reader asked the I/O thread to stop (or went away).
///
/// Only consulted *between* reads. An in-flight `read_at` hands `buf` to the
/// kernel until its CQE is reaped, so the read future must never be dropped
/// mid-flight: the runtime teardown that follows frees the buffer while the
/// kernel is still writing into it (heap corruption, SIGSEGV in unrelated
/// frees). Cancelling `publish` is fine — it is an in-process handoff.
fn stop_requested(stop: &AsyncReceiver<()>) -> bool {
    !matches!(stop.try_recv(), Ok(None))
}

/// Positional reads into an [`AlignedBuffer`] window.
///
/// Implemented by [`monoio::fs::File`]; tests use a source that returns short
/// reads to exercise [`fill_buffer_at`].
trait ReadAt {
    async fn read_at(
        &self,
        buf: SliceMut<AlignedBuffer<u8>>,
        pos: u64,
    ) -> BufResult<usize, SliceMut<AlignedBuffer<u8>>>;
}

impl ReadAt for monoio::fs::File {
    async fn read_at(
        &self,
        buf: SliceMut<AlignedBuffer<u8>>,
        pos: u64,
    ) -> BufResult<usize, SliceMut<AlignedBuffer<u8>>> {
        monoio::fs::File::read_at(self, buf, pos).await
    }
}

/// Reads from `src` starting at `off` until `buf` is full or `end` is reached,
/// and returns the number of bytes read (also stored as `buf`'s length).
///
/// A single positional read may return fewer bytes than requested. Publishing
/// such a buffer as is would split a block across two buffers, and the reader
/// only takes whole blocks from each buffer, so all following blocks would be
/// misaligned. Filling the buffer completely keeps every published buffer a
/// whole number of blocks, except the last one, which ends at `end`.
///
/// Hitting end of file before `end` is reported as [`ErrorKind::UnexpectedEof`].
async fn fill_buffer_at<R: ReadAt>(
    src: &R,
    mut buf: AlignedBuffer<u8>,
    off: u64,
    end: u64,
) -> (Result<usize>, AlignedBuffer<u8>) {
    let cap = buf.capacity();
    let mut filled = 0usize;
    buf.set_len(0);
    while filled < cap {
        let pos = off + filled as u64;
        if pos >= end {
            break;
        }
        let want = (end - pos).min((cap - filled) as u64) as usize;
        let (res, slice) = src.read_at(buf.slice_mut(filled..filled + want), pos).await;
        buf = slice.into_inner();
        match res {
            Ok(0) => {
                buf.set_len(filled);
                let err = Error::new(
                    ErrorKind::UnexpectedEof,
                    format!("EOF at offset {pos}, expected data up to {end}"),
                );
                return (Err(err), buf);
            }
            Ok(n) => {
                filled += n;
                // The read already records this, but the next `slice_mut`
                // relies on it, so do not depend on the source for it.
                buf.set_len(filled);
            }
            Err(e) => {
                buf.set_len(filled);
                return (Err(e), buf);
            }
        }
    }
    buf.set_len(filled);
    (Ok(filled), buf)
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
        .build()
        .unwrap()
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
                while off < aligned_end {
                    if stop_requested(&stop_rx) {
                        return Ok(());
                    }
                    let (res, b) = fill_buffer_at(&file, buf, off, aligned_end).await;
                    buf = b;
                    off += res? as u64;
                    if let Some(next) = publish_until_stop(writer, buf, &mut stop_rx).await {
                        buf = next;
                    } else {
                        return Ok(());
                    }
                }
                if tail_len > 0 {
                    if stop_requested(&stop_rx) {
                        return Ok(());
                    }
                    let mut opts = monoio::fs::OpenOptions::new();
                    opts.read(true);
                    let tail = opts.open(&path).await?;
                    let tail_end = aligned_end + tail_len as u64;
                    let (res, b) = fill_buffer_at(&tail, buf, aligned_end, tail_end).await;
                    buf = b;
                    res?;
                    let _ = publish_until_stop(writer, buf, &mut stop_rx).await;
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
                while off < end {
                    if stop_requested(&stop_rx) {
                        return Ok(());
                    }
                    let (res, b) = fill_buffer_at(&file, buf, off, end).await;
                    buf = b;
                    off += res? as u64;
                    if let Some(next) = publish_until_stop(writer, buf, &mut stop_rx).await {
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
    use std::cell::Cell;

    use super::*;

    /// In-memory source whose reads return at most `max_read` bytes, a size
    /// that is deliberately not a multiple of the block size.
    struct ShortReads {
        data: Vec<u8>,
        max_read: usize,
        calls: Cell<usize>,
    }

    impl ReadAt for ShortReads {
        async fn read_at(
            &self,
            mut buf: SliceMut<AlignedBuffer<u8>>,
            pos: u64,
        ) -> BufResult<usize, SliceMut<AlignedBuffer<u8>>> {
            self.calls.set(self.calls.get() + 1);
            let start = (pos as usize).min(self.data.len());
            let n = (self.data.len() - start)
                .min(self.max_read)
                .min(buf.bytes_total());
            // SAFETY: `write_ptr` points to `bytes_total() >= n` writable bytes
            // that do not overlap `self.data`; `set_init` records exactly the
            // bytes just written.
            unsafe {
                std::ptr::copy_nonoverlapping(self.data[start..].as_ptr(), buf.write_ptr(), n);
                buf.set_init(n);
            }
            (Ok(n), buf)
        }
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    fn new_buf() -> AlignedBuffer<u8> {
        AlignedBuffer::with_alignment(BUFFER_SIZE, BUFFER_ALIGN)
    }

    #[monoio::test]
    async fn fill_buffer_at_stitches_short_reads() {
        // Two and a half buffers of data, read 100 KiB + 3 bytes at a time.
        let total = 2 * BUFFER_SIZE + 8 * BLOCK_SIZE;
        let src = ShortReads {
            data: pattern(total),
            max_read: 100 * 1024 + 3,
            calls: Cell::new(0),
        };

        let mut off = 0u64;
        let mut buf = new_buf();
        let mut lens = Vec::new();
        while off < total as u64 {
            let (res, b) = fill_buffer_at(&src, buf, off, total as u64).await;
            buf = b;
            let n = res.expect("fill succeeds");
            assert_eq!(buf.len(), n);
            assert_eq!(&buf[..n], &src.data[off as usize..off as usize + n]);
            // Every buffer is block-aligned and accepted by the consumer check.
            let blocks = whole_blocks_in_buffer(n, total as u64 - off).expect("aligned buffer");
            assert_eq!(blocks * BLOCK_SIZE, n);
            lens.push(n);
            off += n as u64;
        }

        assert_eq!(lens, vec![BUFFER_SIZE, BUFFER_SIZE, 8 * BLOCK_SIZE]);
        assert!(src.calls.get() > lens.len(), "reads were actually short");
    }

    #[monoio::test]
    async fn fill_buffer_at_stops_at_region_end() {
        let src = ShortReads {
            data: pattern(BUFFER_SIZE),
            max_read: usize::MAX,
            calls: Cell::new(0),
        };
        // The region ends before the data does; bytes past `end` are not read.
        let end = 3 * BLOCK_SIZE as u64;
        let (res, buf) = fill_buffer_at(&src, new_buf(), 0, end).await;
        assert_eq!(res.unwrap(), 3 * BLOCK_SIZE);
        assert_eq!(buf.len(), 3 * BLOCK_SIZE);
    }

    #[monoio::test]
    async fn fill_buffer_at_reports_early_eof() {
        let src = ShortReads {
            data: pattern(BLOCK_SIZE + 17),
            max_read: 4096,
            calls: Cell::new(0),
        };
        let (res, buf) = fill_buffer_at(&src, new_buf(), 0, 2 * BLOCK_SIZE as u64).await;
        assert_eq!(res.unwrap_err().kind(), ErrorKind::UnexpectedEof);
        assert_eq!(buf.len(), BLOCK_SIZE + 17);
    }

    #[test]
    fn whole_blocks_in_buffer_accepts_aligned_buffers() {
        let block = BLOCK_SIZE as u64;
        // Full buffer in the middle of the stream.
        assert_eq!(
            whole_blocks_in_buffer(BUFFER_SIZE, 40 * block).unwrap(),
            BLOCKS_PER_DISK_BUFFER
        );
        // Final, partially filled buffer.
        assert_eq!(
            whole_blocks_in_buffer(3 * BLOCK_SIZE, 3 * block).unwrap(),
            3
        );
        // Buffer longer than what is left: only the remaining blocks count.
        assert_eq!(whole_blocks_in_buffer(BUFFER_SIZE, 2 * block).unwrap(), 2);
    }

    #[test]
    fn whole_blocks_in_buffer_rejects_partial_blocks() {
        let block = BLOCK_SIZE as u64;
        // A short read published before the end of the stream.
        let err = whole_blocks_in_buffer(BLOCK_SIZE + 4096, 10 * block).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        let err = whole_blocks_in_buffer(BLOCK_SIZE - 1, 10 * block).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        // An empty buffer while data remains.
        let err = whole_blocks_in_buffer(0, block).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
        // More blocks than one disk buffer can hold.
        let err = whole_blocks_in_buffer(2 * BUFFER_SIZE, 64 * block).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }
}
