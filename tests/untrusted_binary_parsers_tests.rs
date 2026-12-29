//! Tier-2 Untrusted Binary Parser Security Tests (Gap #10):
//! Verifies `kuku-apk` (`zip_reader`, `axml`, `arsc`, `inspect_package_bytes`) against malformed,
//! truncated, integer-overflowing, cyclic, and compression-bomb inputs with ZERO panics and ZERO OOM.

use std::io::Write;

use flate2::Compression;
use flate2::write::DeflateEncoder;
use kuku_apk::arsc::ArscIndex;
use kuku_apk::axml::{parse_android_manifest, parse_xml_drawable_refs};
use kuku_apk::inspect_package_bytes;
use kuku_apk::zip_reader::{ZipSliceIndex, ZipSource};

fn build_stored_or_deflated_zip(
    entry_name: &str,
    method: u16,
    compressed: &[u8],
    uncompressed_len_header: u32,
) -> Vec<u8> {
    let mut out = Vec::new();
    let name_bytes = entry_name.as_bytes();
    let local_offset = out.len() as u32;

    // Local File Header
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&0u32.to_le_bytes()); // crc32
    out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    out.extend_from_slice(&uncompressed_len_header.to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(compressed);

    // Central Directory Header
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    out.extend_from_slice(&uncompressed_len_header.to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&local_offset.to_le_bytes());
    out.extend_from_slice(name_bytes);
    let cd_size = (out.len() as u32) - cd_offset;

    // EOCD
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

#[test]
fn zip_reader_rejects_corrupt_eocd_overflows_and_deflate_bombs_without_panic() {
    // Empty and short buffers
    assert!(ZipSliceIndex::parse(&[]).is_err());
    assert!(ZipSliceIndex::parse(b"PK\x05\x06short").is_err());

    // EOCD with fabricated huge comment length & out-of-bounds central directory offset
    let mut bad_eocd = vec![0u8; 22];
    bad_eocd[0..4].copy_from_slice(&0x0605_4b50u32.to_le_bytes());
    bad_eocd[10..12].copy_from_slice(&1u16.to_le_bytes()); // 1 entry
    bad_eocd[12..16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // huge CD size
    bad_eocd[16..20].copy_from_slice(&0xFFFF_FF00u32.to_le_bytes()); // huge CD offset
    assert!(ZipSliceIndex::parse(&bad_eocd).is_err());

    // ZIP deflate bomb: 20 MiB of zeros claiming uncompressed size = 100 bytes in header,
    // read with a 1 MiB cap -> MUST return Err rather than allocating 20 MiB!
    let zeros = vec![0u8; 20 * 1024 * 1024];
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&zeros).unwrap();
    let bomb_deflated = enc.finish().unwrap();
    assert!(bomb_deflated.len() < 32_768);

    let bomb_zip = build_stored_or_deflated_zip("AndroidManifest.xml", 8, &bomb_deflated, 100);
    let idx = ZipSliceIndex::parse(&bomb_zip).expect("ZIP structure itself parses");
    assert!(
        idx.read_by_index_capped(0, 1024 * 1024).is_err(),
        "deflate bomb exceeding cap must be rejected even when header lies about uncompressed size"
    );
    assert!(
        inspect_package_bytes(&bomb_zip, "bomb.apk").is_err(),
        "inspect_package_bytes must reject deflate-bomb AndroidManifest.xml"
    );
}

#[test]
fn axml_and_arsc_parsers_survive_truncated_cyclic_and_malformed_chunks_without_panic() {
    // Empty, short, bad magic
    assert!(parse_android_manifest(&[]).is_err());
    assert!(parse_android_manifest(&[0x03, 0x00, 0x08, 0x00]).is_err());

    // Valid AXML header (type 0x0003) followed by zero-size chunk (infinite-loop trap if unchecked!).
    // Parser must break cleanly without looping and leave package_name empty; full APK inspection rejects it.
    let mut zero_chunk_axml = Vec::new();
    zero_chunk_axml.extend_from_slice(&0x0003u16.to_le_bytes()); // RES_XML_TYPE
    zero_chunk_axml.extend_from_slice(&8u16.to_le_bytes());
    zero_chunk_axml.extend_from_slice(&24u32.to_le_bytes());
    // Inner chunk with size == 0
    zero_chunk_axml.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
    zero_chunk_axml.extend_from_slice(&8u16.to_le_bytes());
    zero_chunk_axml.extend_from_slice(&0u32.to_le_bytes()); // size 0!
    zero_chunk_axml.extend_from_slice(&[0u8; 8]);
    let parsed_zero = parse_android_manifest(&zero_chunk_axml)
        .expect("zero-size inner chunk breaks cleanly without panic or infinite loop");
    assert!(parsed_zero.package_name.is_none());
    let zero_apk_zip = build_stored_or_deflated_zip(
        "AndroidManifest.xml",
        0,
        &zero_chunk_axml,
        zero_chunk_axml.len() as u32,
    );
    assert!(
        inspect_package_bytes(&zero_apk_zip, "zero_chunk.apk").is_err(),
        "APK with broken/empty package_name manifest must be rejected by inspect_package_bytes"
    );
    let _ = parse_xml_drawable_refs(&zero_chunk_axml);

    // String pool claiming 0x7FFF_FFFF strings inside a 40-byte slice
    let mut huge_pool_axml = Vec::new();
    huge_pool_axml.extend_from_slice(&0x0003u16.to_le_bytes());
    huge_pool_axml.extend_from_slice(&8u16.to_le_bytes());
    huge_pool_axml.extend_from_slice(&44u32.to_le_bytes());
    huge_pool_axml.extend_from_slice(&0x0001u16.to_le_bytes());
    huge_pool_axml.extend_from_slice(&28u16.to_le_bytes());
    huge_pool_axml.extend_from_slice(&36u32.to_le_bytes());
    huge_pool_axml.extend_from_slice(&0x7FFF_FFFFu32.to_le_bytes()); // string_count
    huge_pool_axml.extend_from_slice(&0u32.to_le_bytes()); // style_count
    huge_pool_axml.extend_from_slice(&0x0100u32.to_le_bytes()); // UTF-8 flag
    huge_pool_axml.extend_from_slice(&28u32.to_le_bytes()); // strings_start
    huge_pool_axml.extend_from_slice(&0u32.to_le_bytes()); // styles_start
    huge_pool_axml.extend_from_slice(&[0xFF; 8]);
    let _ = parse_android_manifest(&huge_pool_axml);

    // ARSC with zero-length inner chunk & huge offsets (must terminate cleanly, never loop or panic)
    let mut bad_arsc = Vec::new();
    bad_arsc.extend_from_slice(&0x0002u16.to_le_bytes()); // RES_TABLE_TYPE
    bad_arsc.extend_from_slice(&12u16.to_le_bytes());
    bad_arsc.extend_from_slice(&28u32.to_le_bytes());
    bad_arsc.extend_from_slice(&1u32.to_le_bytes()); // package count
    // Zero-size inner chunk
    bad_arsc.extend_from_slice(&0x0200u16.to_le_bytes());
    bad_arsc.extend_from_slice(&0u16.to_le_bytes());
    bad_arsc.extend_from_slice(&0u32.to_le_bytes());
    bad_arsc.extend_from_slice(&[0u8; 8]);
    let arsc = ArscIndex::parse(&bad_arsc);
    assert!(arsc.resolve_string(0x7f01_0001, None).is_none());
    assert!(arsc.resolve_best_icon_path(0x7f02_0001).is_none());
}

#[test]
fn deterministic_fuzz_malformed_inputs_never_panic_across_all_apk_parsers() {
    // Simple deterministic LCG (no external RNG dependency, 100% reproducible)
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next_u8 = || -> u8 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as u8
    };

    for case in 0..200usize {
        let len = (case * 17) % 512;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = next_u8();
        }
        // Inject realistic magic prefixes on alternating cases to reach deeper parser branches.
        if len >= 4 {
            match case % 4 {
                0 => buf[0..4].copy_from_slice(&0x0403_4b50u32.to_le_bytes()),
                1 => buf[0..4].copy_from_slice(&[0x03, 0x00, 0x08, 0x00]),
                2 => buf[0..4].copy_from_slice(&[0x02, 0x00, 0x0C, 0x00]),
                _ => {}
            }
        }
        let _ = ZipSliceIndex::parse(&buf);
        let _ = parse_android_manifest(&buf);
        let _ = parse_xml_drawable_refs(&buf);
        let _ = ArscIndex::parse(&buf);
        let _ = inspect_package_bytes(&buf, "fuzz.apk");
    }
}
