use std::{fs::File, io::Write, u32};

use lz4_flex::frame::FrameInfo;
use zeekstd::{EncodeOptions, FrameSizePolicy};
use zstd::{
    bulk::Compressor,
    zstd_safe::{
        CCtx, CParameter, InBuffer, OutBuffer, compress_bound, zstd_sys::ZSTD_EndDirective,
    },
};

const FRAMES: usize = 64;

fn make_data() -> Vec<u8> {
    let frame_data = ('a'..'z')
        .map(|c| [c as u8; 4096])
        .flatten()
        .collect::<Vec<_>>();
    let mut uncompressed = File::create("data").unwrap();
    for _ in 0..FRAMES {
        uncompressed.write_all(&frame_data).unwrap();
    }
    uncompressed.flush().unwrap();
    frame_data
}

fn run_lz4(frame_data: &[u8]) {
    let frame_info = FrameInfo::new()
        .content_size(Some(frame_data.len() as u64))
        .block_size(lz4_flex::frame::BlockSize::Auto)
        .block_mode(lz4_flex::frame::BlockMode::Linked)
        // .block_checksums(true)
        .content_checksum(true);

    let mut compressed = File::create("data.lz4").unwrap();
    for _ in 0..FRAMES {
        let mut wtr =
            lz4_flex::frame::FrameEncoder::with_frame_info(frame_info.clone(), compressed);
        wtr.write_all(&frame_data).unwrap();
        compressed = wtr.finish().unwrap();
    }

    compressed.flush().unwrap();
}

fn run_zstd(frame_data: &[u8]) {
    let mut compressed = File::create("data.zstd").unwrap();
    let mut compressor = Compressor::new(3).unwrap();

    compressor.include_checksum(true).unwrap();
    compressor.include_contentsize(true).unwrap();

    let mut buf = Vec::with_capacity(compress_bound(frame_data.len()));

    for _ in 0..FRAMES {
        buf.clear();
        compressor
            .compress_to_buffer(&frame_data, &mut buf)
            .unwrap();
        compressed.write_all(&buf).unwrap();
    }

    compressed.flush().unwrap();
}

fn run_zeekstd_2(frame_data: &[u8]) {
    let compressed = File::create("data.zst").unwrap();

    let mut cctx = CCtx::create();
    cctx.set_pledged_src_size(Some((frame_data.len()) as u64))
        .unwrap();
    cctx.set_parameter(CParameter::ContentSizeFlag(true))
        .unwrap();

    let mut encoder = EncodeOptions::with_cctx(cctx)
        .checksum_flag(true)
        .compression_level(3)
        .frame_size_policy(FrameSizePolicy::Uncompressed(frame_data.len() as u32))
        .into_encoder(compressed)
        .unwrap();

    for _ in 0..FRAMES {
        encoder.write_all(&frame_data).unwrap();
    }
    encoder.end_frame().unwrap();
    encoder.flush().unwrap();
}

fn run_zeekstd(frame_data: &[u8]) {
    let mut compressed = File::create("data.zstd.stream").unwrap();

    let mut cctx = CCtx::create();
    cctx.set_parameter(CParameter::ContentSizeFlag(true))
        .unwrap();
    cctx.set_pledged_src_size(Some((frame_data.len()) as u64))
        .unwrap();

    let mut encoder = EncodeOptions::with_cctx(cctx)
        .checksum_flag(true)
        .compression_level(3)
        .frame_size_policy(FrameSizePolicy::Uncompressed(u32::MAX))
        .into_raw_encoder()
        .unwrap();

    for _ in 0..FRAMES {
        let mut in_progress = 0;
        let mut out_progress = 0;
        let mut buf = vec![0u8; frame_data.len() * 2];

        // compress the frame
        while in_progress < frame_data.len() {
            let prog = encoder
                .compress(&frame_data[in_progress..], &mut buf[out_progress..])
                .unwrap();
            in_progress += prog.in_progress();
            out_progress += prog.out_progress();
        }

        // finalize the frame
        loop {
            let prog = encoder.end_frame(&mut buf[out_progress..]).unwrap();
            out_progress += prog.out_progress();
            if prog.data_left() == 0 {
                break;
            }
        }

        // write the frame to the file
        compressed.write_all(&buf[..out_progress]).unwrap();
    }

    compressed.flush().unwrap();
}

fn run_zstd_raw(frame_data: &[u8]) {
    let mut compressed = File::create("data.zstd.raw").unwrap();

    let mut cctx = CCtx::create();
    cctx.set_parameter(CParameter::ContentSizeFlag(true))
        .unwrap();
    cctx.set_parameter(CParameter::ChecksumFlag(true)).unwrap();
    cctx.set_parameter(CParameter::CompressionLevel(3)).unwrap();

    let mut buf = vec![0u8; CCtx::out_size()];

    for _ in 0..FRAMES {
        // must be set before writing each frame
        cctx.set_pledged_src_size(Some((frame_data.len()) as u64))
            .unwrap();

        let mut in_buf = InBuffer::around(&frame_data);
        let mut out_buf = OutBuffer::around(&mut buf);

        // compress the frame
        while in_buf.pos() < frame_data.len() {
            assert!(
                out_buf.pos() < out_buf.capacity(),
                "for now we assume outbuf can handle the entire compression"
            );

            cctx.compress_stream2(
                &mut out_buf,
                &mut in_buf,
                ZSTD_EndDirective::ZSTD_e_continue,
            )
            .unwrap();
        }

        // finalize the frame
        let mut empty_buf = InBuffer::around(&[]);
        loop {
            assert!(
                out_buf.pos() < out_buf.capacity(),
                "for now we assume outbuf can handle the entire compression"
            );
            let n = cctx
                .compress_stream2(&mut out_buf, &mut empty_buf, ZSTD_EndDirective::ZSTD_e_end)
                .unwrap();
            if n == 0 {
                break;
            }
        }

        // prepare the context for the next frame
        cctx.reset(zstd::zstd_safe::ResetDirective::SessionOnly)
            .unwrap();

        // write the frame to the file
        compressed.write_all(out_buf.as_slice()).unwrap();
    }

    compressed.flush().unwrap();
}

fn main() {
    let frame_data = make_data();
    run_lz4(&frame_data);
    run_zstd(&frame_data);
    run_zeekstd(&frame_data);
    run_zeekstd_2(&frame_data);
    run_zstd_raw(&frame_data);
}
