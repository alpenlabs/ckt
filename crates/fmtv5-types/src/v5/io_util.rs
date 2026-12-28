//! Shared exact-read I/O helpers and error propagation for triple-buffered `monoio` readers.

use std::future::Future;
use std::io::{Error, ErrorKind, Result};
use std::path::Path;
use std::pin::pin;
use std::sync::{Arc, Mutex};

use cynosure::site_d::triplebuffer::{AlignedBuffer, TripleBufReader};
use kanal::AsyncReceiver;
use monoio::buf::SliceMut;
use monoio::fs::File;
use monoio::select;

/// Shared slot for propagating a terminal I/O thread error back to the reader.
pub(crate) type IoErrorSlot = Arc<Mutex<Option<Error>>>;

/// Records the first terminal error encountered by the background I/O thread.
pub(crate) fn store_io_error(slot: &IoErrorSlot, err: Error) {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        *guard = Some(err);
    }
}

/// Takes any recorded terminal error from the background I/O thread.
pub(crate) fn take_io_error(slot: &IoErrorSlot) -> Option<Error> {
    slot.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Retrieves the next filled buffer from a [`TripleBufReader`], failing closed
/// with the background I/O thread's error instead of hanging or returning silent
/// EOF if the I/O thread terminates with an error.
pub(crate) async fn next_triple_buf(
    reader: &mut TripleBufReader<u8>,
    cur_buf: &mut Option<AlignedBuffer<u8>>,
    io_done_rx: &AsyncReceiver<()>,
    io_error: &IoErrorSlot,
    io_failed: &mut bool,
) -> Result<AlignedBuffer<u8>> {
    if *io_failed {
        return Err(Error::other("I/O thread previously failed"));
    }

    let prev = cur_buf.take();
    let prev_back = match reader.try_next(prev) {
        Ok(buf) => return Ok(buf),
        Err(prev_back) => prev_back,
    };

    if let Some(err) = take_io_error(io_error) {
        *cur_buf = prev_back;
        *io_failed = true;
        return Err(err);
    }

    let next_opt = {
        let mut next_fut = pin!(reader.next(prev_back));
        let mut done_fut = pin!(io_done_rx.recv());
        select! {
            buf = &mut next_fut => Some(buf),
            _ = &mut done_fut => None,
        }
    };

    match next_opt {
        Some(buf) => Ok(buf),
        None => {
            let held = reader.take_held_buffer();
            match reader.try_next(held) {
                Ok(buf) => Ok(buf),
                Err(held_back) => {
                    *cur_buf = held_back;
                    *io_failed = true;
                    if let Some(err) = take_io_error(io_error) {
                        return Err(err);
                    }
                    Err(Error::new(
                        ErrorKind::UnexpectedEof,
                        "I/O thread terminated before supplying expected bytes",
                    ))
                }
            }
        }
    }
}

/// Outcome of reading an exact byte count into an [`AlignedBuffer`].
pub(crate) enum ReadExactOutcome {
    /// Filled `buf[..target_len]` completely (`buf.len() == target_len`).
    Filled(AlignedBuffer<u8>),
    /// The reader signaled stop between read syscalls.
    Stopped,
}

/// Outcome of the primary aligned-read phase before any buffered fallback.
enum PrimaryReadOutcome {
    /// Filled `buf[..target_len]` completely.
    Filled(AlignedBuffer<u8>),
    /// The reader signaled stop between read syscalls.
    Stopped,
    /// A partial read left the remaining `(buf + filled, offset + filled, rem)`
    /// misaligned for `O_DIRECT`; finish `[filled..target_len]` via buffered I/O.
    NeedsFallback {
        buf: AlignedBuffer<u8>,
        filled: usize,
    },
}

/// Whether the reader asked the I/O thread to stop (or went away).
///
/// Only consulted *between* reads. An in-flight `read_at` hands `buf` to the
/// kernel until its CQE is reaped, so the read future must never be dropped
/// mid-flight: the runtime teardown that follows frees the buffer while the
/// kernel is still writing into it (heap corruption, SIGSEGV in unrelated
/// frees). Cancelling `publish` is fine — it is an in-process handoff.
pub(crate) fn stop_requested(stop: &AsyncReceiver<()>) -> bool {
    !matches!(stop.try_recv(), Ok(None))
}

#[inline]
fn is_direct_aligned(filled: usize, offset: u64, target_len: usize, align: usize) -> bool {
    let align_u64 = align as u64;
    let pos = offset + filled as u64;
    let remaining = target_len - filled;
    filled.is_multiple_of(align) && pos.is_multiple_of(align_u64) && remaining.is_multiple_of(align)
}

/// Reads exactly `target_len` bytes from `file` starting at `offset` into `buf`,
/// looping on short reads and [`ErrorKind::Interrupted`].
///
/// When `direct_align` is `Some(align)` (for Linux `O_DIRECT` descriptors) and a
/// short read leaves `(buf + filled, offset + filled, target_len - filled)` not
/// aligned to `align`, the remainder is finished cleanly via a lazily opened
/// buffered [`File`] handle at `fallback_path` instead of issuing a misaligned
/// `O_DIRECT` read that would fail with `EINVAL`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn read_exact_aligned(
    file: &File,
    fallback_path: Option<&Path>,
    buffered_file: &mut Option<File>,
    direct_align: Option<usize>,
    buf: AlignedBuffer<u8>,
    offset: u64,
    target_len: usize,
    stop_rx: &AsyncReceiver<()>,
    eof_context: &'static str,
) -> Result<ReadExactOutcome> {
    match read_primary_with(
        buf,
        offset,
        target_len,
        direct_align,
        stop_rx,
        eof_context,
        |slice, pos| file.read_at(slice, pos),
    )
    .await?
    {
        PrimaryReadOutcome::Filled(buf) => Ok(ReadExactOutcome::Filled(buf)),
        PrimaryReadOutcome::Stopped => Ok(ReadExactOutcome::Stopped),
        PrimaryReadOutcome::NeedsFallback { buf, filled } => {
            if buffered_file.is_none() {
                let path = fallback_path.ok_or_else(|| {
                    Error::new(
                        ErrorKind::InvalidInput,
                        "misaligned O_DIRECT short read without buffered fallback path",
                    )
                })?;
                let mut opts = monoio::fs::OpenOptions::new();
                opts.read(true);
                *buffered_file = Some(opts.open(path).await?);
            }
            let fb = buffered_file
                .as_ref()
                .expect("buffered fallback file initialized above");
            read_remainder_unaligned_with(
                buf,
                offset,
                filled,
                target_len,
                stop_rx,
                eof_context,
                |slice, pos| fb.read_at(slice, pos),
            )
            .await
        }
    }
}

/// Generic short-read loop driver for [`read_exact_aligned`].
///
/// Loops until `target_len` bytes are read into `buf[0..target_len]`, advancing
/// both the buffer slice and file offset after every partial read. When
/// `direct_align` is `Some(align)` and a partial read leaves the remaining read
/// misaligned, seamlessly switches to `read_fallback_at` at `offset + filled`.
/// Returns [`ErrorKind::UnexpectedEof`] if a read yields `0` bytes before completion.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn read_exact_aligned_with<F1, Fut1, F2, Fut2>(
    buf: AlignedBuffer<u8>,
    offset: u64,
    target_len: usize,
    direct_align: Option<usize>,
    stop_rx: &AsyncReceiver<()>,
    eof_context: &'static str,
    read_primary_at: F1,
    read_fallback_at: F2,
) -> Result<ReadExactOutcome>
where
    F1: FnMut(SliceMut<AlignedBuffer<u8>>, u64) -> Fut1,
    Fut1: Future<Output = (Result<usize>, SliceMut<AlignedBuffer<u8>>)>,
    F2: FnMut(SliceMut<AlignedBuffer<u8>>, u64) -> Fut2,
    Fut2: Future<Output = (Result<usize>, SliceMut<AlignedBuffer<u8>>)>,
{
    match read_primary_with(
        buf,
        offset,
        target_len,
        direct_align,
        stop_rx,
        eof_context,
        read_primary_at,
    )
    .await?
    {
        PrimaryReadOutcome::Filled(buf) => Ok(ReadExactOutcome::Filled(buf)),
        PrimaryReadOutcome::Stopped => Ok(ReadExactOutcome::Stopped),
        PrimaryReadOutcome::NeedsFallback { buf, filled } => {
            read_remainder_unaligned_with(
                buf,
                offset,
                filled,
                target_len,
                stop_rx,
                eof_context,
                read_fallback_at,
            )
            .await
        }
    }
}

async fn read_primary_with<F, Fut>(
    mut buf: AlignedBuffer<u8>,
    offset: u64,
    target_len: usize,
    direct_align: Option<usize>,
    stop_rx: &AsyncReceiver<()>,
    eof_context: &'static str,
    mut read_slice_at: F,
) -> Result<PrimaryReadOutcome>
where
    F: FnMut(SliceMut<AlignedBuffer<u8>>, u64) -> Fut,
    Fut: Future<Output = (Result<usize>, SliceMut<AlignedBuffer<u8>>)>,
{
    assert!(
        target_len <= buf.capacity(),
        "target_len {target_len} exceeds AlignedBuffer capacity {}",
        buf.capacity()
    );

    let mut filled = 0usize;
    while filled < target_len {
        if stop_requested(stop_rx) {
            return Ok(PrimaryReadOutcome::Stopped);
        }

        if let Some(align) = direct_align
            && !is_direct_aligned(filled, offset, target_len, align)
        {
            return Ok(PrimaryReadOutcome::NeedsFallback { buf, filled });
        }

        buf.set_len(filled);
        let slice = SliceMut::new(buf, filled, target_len);
        let (res, slice) = read_slice_at(slice, offset + filled as u64).await;
        buf = slice.into_inner();

        match res {
            Ok(0) => {
                return Err(Error::new(ErrorKind::UnexpectedEof, eof_context));
            }
            Ok(n) => {
                let remaining = target_len - filled;
                if n > remaining {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "read returned more bytes than requested",
                    ));
                }
                filled += n;
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    buf.set_len(filled);
    Ok(PrimaryReadOutcome::Filled(buf))
}

async fn read_remainder_unaligned_with<F, Fut>(
    mut buf: AlignedBuffer<u8>,
    offset: u64,
    mut filled: usize,
    target_len: usize,
    stop_rx: &AsyncReceiver<()>,
    eof_context: &'static str,
    mut read_slice_at: F,
) -> Result<ReadExactOutcome>
where
    F: FnMut(SliceMut<AlignedBuffer<u8>>, u64) -> Fut,
    Fut: Future<Output = (Result<usize>, SliceMut<AlignedBuffer<u8>>)>,
{
    while filled < target_len {
        if stop_requested(stop_rx) {
            return Ok(ReadExactOutcome::Stopped);
        }

        buf.set_len(filled);
        let slice = SliceMut::new(buf, filled, target_len);
        let (res, slice) = read_slice_at(slice, offset + filled as u64).await;
        buf = slice.into_inner();

        match res {
            Ok(0) => {
                return Err(Error::new(ErrorKind::UnexpectedEof, eof_context));
            }
            Ok(n) => {
                let remaining = target_len - filled;
                if n > remaining {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "read returned more bytes than requested",
                    ));
                }
                filled += n;
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    buf.set_len(filled);
    Ok(ReadExactOutcome::Filled(buf))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use kanal::bounded_async;
    use monoio::buf::IoBufMut;

    use super::*;

    #[monoio::test]
    async fn read_exact_aligned_loops_on_short_reads_and_eintr() {
        let source: Vec<u8> = (0..10_000u32)
            .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
            .collect();
        let start_offset = 4096u64;
        let target_len = 8192usize;
        let buf = AlignedBuffer::<u8>::with_alignment(16_384, 4096);
        let (_stop_tx, stop_rx) = bounded_async::<()>(1);

        // Simulate fragmented short reads interspersed with EINTR (buffered path).
        let mut schedule: VecDeque<Result<usize>> = VecDeque::from([
            Ok(1000),
            Err(Error::new(ErrorKind::Interrupted, "EINTR")),
            Ok(2048),
            Ok(500),
            Err(Error::new(ErrorKind::Interrupted, "EINTR")),
            Ok(4644), // remaining to reach 8192
        ]);
        let mut observed_offsets = Vec::new();
        let mut observed_lens = Vec::new();

        let outcome = read_exact_aligned_with(
            buf,
            start_offset,
            target_len,
            None,
            &stop_rx,
            "unexpected eof",
            |mut slice, pos| {
                let step = schedule.pop_front().expect("unexpected extra read");
                let req_len = slice.bytes_total();
                observed_offsets.push(pos);
                observed_lens.push(req_len);
                let src = &source;
                async move {
                    match step {
                        Ok(n) => {
                            let rel = (pos - start_offset) as usize;
                            // SAFETY: `slice.write_ptr()` is valid for `req_len` bytes and `n <= req_len`.
                            unsafe {
                                std::ptr::copy_nonoverlapping(
                                    src[rel..rel + n].as_ptr(),
                                    slice.write_ptr(),
                                    n,
                                );
                                slice.set_init(n);
                            }
                            (Ok(n), slice)
                        }
                        Err(e) => (Err(e), slice),
                    }
                }
            },
            |_slice, _pos| async move {
                panic!("fallback must not be called when direct_align is None");
            },
        )
        .await
        .expect("short-read loop should succeed");

        let filled = match outcome {
            ReadExactOutcome::Filled(b) => b,
            ReadExactOutcome::Stopped => panic!("unexpected stop"),
        };

        assert_eq!(filled.len(), target_len);
        assert_eq!(&filled[..], &source[..target_len]);
        assert_eq!(
            observed_offsets,
            vec![
                start_offset,
                start_offset + 1000,
                start_offset + 1000,
                start_offset + 3048,
                start_offset + 3548,
                start_offset + 3548,
            ]
        );
        assert_eq!(observed_lens, vec![8192, 7192, 7192, 5144, 4644, 4644]);
    }

    #[monoio::test]
    async fn read_exact_aligned_falls_back_on_misaligned_short_read() {
        let source: Vec<u8> = (0..12_288u32)
            .map(|i| (i.wrapping_mul(17).wrapping_add(3) & 0xFF) as u8)
            .collect();
        let start_offset = 4096u64;
        let target_len = 12_288usize;
        let buf = AlignedBuffer::<u8>::with_alignment(16_384, 4096);
        let (_stop_tx, stop_rx) = bounded_async::<()>(1);

        // Primary O_DIRECT returns 4096 (aligned -> stays on primary), then 1000 (misaligned -> switches to fallback).
        let mut primary_schedule: VecDeque<Result<usize>> = VecDeque::from([Ok(4096), Ok(1000)]);
        let mut fallback_schedule: VecDeque<Result<usize>> = VecDeque::from([
            Ok(2000),
            Err(Error::new(ErrorKind::Interrupted, "EINTR")),
            Ok(5192), // 4096 + 1000 + 2000 + 5192 == 12288
        ]);
        let mut primary_calls = Vec::new();
        let mut fallback_calls = Vec::new();

        let outcome = read_exact_aligned_with(
            buf,
            start_offset,
            target_len,
            Some(4096),
            &stop_rx,
            "unexpected eof",
            |mut slice, pos| {
                let req_len = slice.bytes_total();
                let ptr_addr = slice.write_ptr() as usize;
                // Enforce strict O_DIRECT 4 KiB alignment on every primary read.
                assert_eq!(ptr_addr % 4096, 0, "O_DIRECT buffer misaligned");
                assert_eq!(pos % 4096, 0, "O_DIRECT offset misaligned");
                assert_eq!(req_len % 4096, 0, "O_DIRECT length misaligned");
                primary_calls.push((pos, req_len));

                let step = primary_schedule
                    .pop_front()
                    .expect("primary must not be called after misaligned short read");
                let src = &source;
                async move {
                    match step {
                        Ok(n) => {
                            let rel = (pos - start_offset) as usize;
                            // SAFETY: `slice.write_ptr()` is valid for `req_len` bytes and `n <= req_len`.
                            unsafe {
                                std::ptr::copy_nonoverlapping(
                                    src[rel..rel + n].as_ptr(),
                                    slice.write_ptr(),
                                    n,
                                );
                                slice.set_init(n);
                            }
                            (Ok(n), slice)
                        }
                        Err(e) => (Err(e), slice),
                    }
                }
            },
            |mut slice, pos| {
                let req_len = slice.bytes_total();
                fallback_calls.push((pos, req_len));
                let step = fallback_schedule
                    .pop_front()
                    .expect("unexpected extra fallback read");
                let src = &source;
                async move {
                    match step {
                        Ok(n) => {
                            let rel = (pos - start_offset) as usize;
                            // SAFETY: `slice.write_ptr()` is valid for `req_len` bytes and `n <= req_len`.
                            unsafe {
                                std::ptr::copy_nonoverlapping(
                                    src[rel..rel + n].as_ptr(),
                                    slice.write_ptr(),
                                    n,
                                );
                                slice.set_init(n);
                            }
                            (Ok(n), slice)
                        }
                        Err(e) => (Err(e), slice),
                    }
                }
            },
        )
        .await
        .expect("misaligned O_DIRECT short read should finish cleanly via fallback");

        let filled = match outcome {
            ReadExactOutcome::Filled(b) => b,
            ReadExactOutcome::Stopped => panic!("unexpected stop"),
        };
        assert_eq!(filled.len(), target_len);
        assert_eq!(&filled[..], &source[..target_len]);
        assert_eq!(primary_calls, vec![(4096, 12_288), (8192, 8192)]);
        assert_eq!(
            fallback_calls,
            vec![(9192, 7192), (11_192, 5192), (11_192, 5192)]
        );
    }

    #[monoio::test]
    async fn read_exact_aligned_returns_unexpected_eof_on_zero_before_completion() {
        let buf = AlignedBuffer::<u8>::with_alignment(8192, 4096);
        let (_stop_tx, stop_rx) = bounded_async::<()>(1);
        let mut schedule: VecDeque<Result<usize>> = VecDeque::from([Ok(512), Ok(0)]);

        let err = read_exact_aligned_with(
            buf,
            0,
            4096,
            None,
            &stop_rx,
            "EOF mid-chunk",
            |mut slice, _pos| {
                let step = schedule.pop_front().expect("unexpected extra read");
                async move {
                    if let Ok(n) = step {
                        unsafe { slice.set_init(n) };
                    }
                    (step, slice)
                }
            },
            |_slice, _pos| async move { unreachable!("direct_align is None") },
        )
        .await
        .err()
        .expect("must fail with UnexpectedEof");

        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[monoio::test]
    async fn read_exact_aligned_respects_stop_between_reads() {
        let buf = AlignedBuffer::<u8>::with_alignment(8192, 4096);
        let (stop_tx, stop_rx) = bounded_async::<()>(1);
        let mut calls = 0usize;

        let outcome = read_exact_aligned_with(
            buf,
            0,
            4096,
            None,
            &stop_rx,
            "EOF",
            |mut slice, _pos| {
                calls += 1;
                let tx = stop_tx.clone();
                async move {
                    // First read returns a short read, then stop is signaled before next iteration.
                    let _ = tx.send(()).await;
                    unsafe { slice.set_init(512) };
                    (Ok(512), slice)
                }
            },
            |_slice, _pos| async move { unreachable!("direct_align is None") },
        )
        .await
        .expect("stop should return Ok(Stopped)");

        assert!(matches!(outcome, ReadExactOutcome::Stopped));
        assert_eq!(calls, 1);
    }
}
