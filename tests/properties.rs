//! Property-based tests: each property is checked against hundreds of random inputs.

use flux::bitmap::Bitmap;
use flux::names::sanitize;
use flux::proto::*;
use proptest::prelude::*;

proptest! {
    /// Whatever bytes a peer sends, parsing returns an error instead of panicking.
    #[test]
    fn control_parser_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = recv_ctrl(&mut bytes.as_slice());
        let _ = read_hello(&mut bytes.as_slice());
    }

    /// A length prefix claiming a huge message is refused without allocating it.
    #[test]
    fn oversized_length_prefix_is_rejected(len in (MAX_CTRL + 1)..=u32::MAX) {
        let msg = len.to_le_bytes();
        prop_assert!(recv_ctrl(&mut msg.as_slice()).is_err());
    }

    #[test]
    fn chunk_header_roundtrips(index in any::<u64>(), len in any::<u32>(), sha in any::<[u8; 32]>()) {
        let h = ChunkHeader { index, len, sha256: sha };
        prop_assert_eq!(ChunkHeader::decode(&h.encode()), h);
    }

    /// Chunks tile the file exactly: no gaps, no overlap, none empty.
    #[test]
    fn chunks_tile_the_file(size in 0u64..(1 << 40), chunk in MIN_CHUNK..=MAX_CHUNK) {
        let n = chunk_count(size, chunk);
        if n > 0 {
            let last = chunk_len(size, chunk, n - 1) as u64;
            prop_assert!(last > 0 && last <= chunk as u64);
            prop_assert_eq!((n - 1) * chunk as u64 + last, size);
        } else {
            prop_assert_eq!(size, 0);
        }
    }

    /// The resume bitmap survives the trip through ranges, and missing + present = all.
    #[test]
    fn bitmap_ranges_roundtrip(len in 0u64..2000, picks in prop::collection::vec(any::<u64>(), 0..300)) {
        let mut b = Bitmap::new(len);
        for p in picks.iter().filter(|_| len > 0) {
            b.set(p % len);
        }
        let back = Bitmap::from_ranges(len, &b.ranges());
        prop_assert_eq!(&back, &b);
        prop_assert_eq!(b.missing().len() as u64 + b.count(), len);
        for w in b.ranges().windows(2) {
            prop_assert!(w[0].1 < w[1].0, "ranges are sorted and never touch");
        }
    }

    /// Any name the receiver accepts is a single, harmless path component.
    #[test]
    fn accepted_names_cannot_escape_the_folder(name in "\\PC{0,40}") {
        if let Ok(n) = sanitize(&name) {
            prop_assert!(!n.is_empty() && n != "." && n != "..");
            prop_assert!(!n.contains('/') && !n.contains('\\') && !n.contains(':'));
            prop_assert!(!n.chars().any(char::is_control));
            let p = std::path::Path::new(&n);
            prop_assert_eq!(p.components().count(), 1);
        }
    }
}
