//! Files packed with gzip.

use miniz_oxide::inflate::decompress_to_vec_with_limit;

/// Unpacks a file of `room` bytes at most. Gives nothing if it is broken.
pub fn read(archive: &[u8], room: usize) -> Option<Vec<u8>> {
    let flags = *archive.get(3)?;
    let mut at = 10;
    if flags & 4 != 0 {
        at += 2 + usize::from(u16::from_le_bytes(
            archive.get(at..at + 2)?.try_into().ok()?,
        ));
    }
    for flag in [8, 16] {
        // A name and a note, each up to a zero.
        if flags & flag != 0 {
            at += archive.get(at..)?.iter().position(|byte| *byte == 0)? + 1;
        }
    }
    if flags & 2 != 0 {
        at += 2;
    }
    decompress_to_vec_with_limit(archive.get(at..)?, room).ok()
}

#[cfg(test)]
mod tests {
    use super::read;

    #[test]
    fn a_packed_text_is_read() {
        let packed = miniz_oxide::deflate::compress_to_vec(&b"hello ".repeat(9), 6);
        for (flags, more) in [
            (0, &b""[..]),
            (8, b"name\0"),
            (4, b"\x02\0xy"),
            (30, b"\x01\0xname\0note\0cc"),
        ] {
            let whole = [
                &[0x1f, 0x8b, 8, flags, 0, 0, 0, 0, 0, 3],
                more,
                &packed,
                &[0; 8],
            ]
            .concat();
            assert_eq!(read(&whole, 54), Some(b"hello ".repeat(9)));
            assert_eq!(read(&whole, 53), None);
            assert_eq!(read(&whole[..12], 54), None);
        }
    }
}
