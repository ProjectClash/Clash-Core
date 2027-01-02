//! How many bytes one core encrypts in a second, with the libraries there are.

use std::hint::black_box;
use std::time::{Duration, Instant};

/// Both libraries have the same way to be asked.
macro_rules! measure {
    ($out:ident, $name:literal, $library:ident, $cipher:ident, $key:literal, $size:expr, $time:expr) => {{
        use $library::aead::{Aad, LessSafeKey, Nonce, UnboundKey, $cipher};
        let key = LessSafeKey::new(UnboundKey::new(&$cipher, &[7; $key]).expect("a key"));
        let nonce = || Nonce::assume_unique_for_key([1; 12]);
        let mut bytes = vec![0_u8; $size];
        let sealed = speed($size, $time, || {
            let tag = key.seal_in_place_separate_tag(nonce(), Aad::empty(), &mut bytes);
            black_box(tag.expect("a tag").as_ref());
        });
        // What is decrypted is no longer what was encrypted, so each time takes a copy, which is taken off again.
        let mut whole = vec![0_u8; $size];
        key.seal_in_place_append_tag(nonce(), Aad::empty(), &mut whole)
            .expect("a tag");
        let mut copy = whole.clone();
        let copied = speed($size, $time, || black_box(&mut copy).copy_from_slice(black_box(&whole)));
        let opened = speed($size, $time, || {
            copy.copy_from_slice(&whole);
            black_box(
                key.open_in_place(nonce(), Aad::empty(), &mut copy)
                    .expect("the same bytes"),
            );
        });
        let opened = 1.0 / (1.0 / opened - 1.0 / copied);
        $out += &format!(
            "{:<10} {:<18} {:>6} | {sealed:6.2} | {opened:6.2}\n",
            $name,
            stringify!($cipher),
            $size
        );
    }};
}

/// Gigabytes a second, as the median of eleven times.
fn speed(size: usize, milliseconds: u64, mut once: impl FnMut()) -> f64 {
    let mut found: Vec<f64> = (0..11)
        .map(|_| {
            let (start, mut count) = (Instant::now(), 0);
            while start.elapsed() < Duration::from_millis(milliseconds) {
                (0..64).for_each(|_| once());
                count += 64;
            }
            (size * count) as f64 / 1e9 / start.elapsed().as_secs_f64()
        })
        .collect();
    found.sort_by(f64::total_cmp);
    found[5]
}

/// Measures all of them with chunks of these lengths, eleven times for so long, and gives a table.
pub fn all(sizes: &[usize], milliseconds: u64) -> String {
    let mut out = "library    cipher              bytes | sealed, GB/s | opened, GB/s\n".to_owned();
    for &size in sizes {
        measure!(out, "ring", ring, AES_128_GCM, 16, size, milliseconds);
        measure!(out, "aws-lc-rs", aws_lc_rs, AES_128_GCM, 16, size, milliseconds);
        measure!(out, "ring", ring, AES_256_GCM, 32, size, milliseconds);
        measure!(out, "aws-lc-rs", aws_lc_rs, AES_256_GCM, 32, size, milliseconds);
        measure!(out, "ring", ring, CHACHA20_POLY1305, 32, size, milliseconds);
        measure!(out, "aws-lc-rs", aws_lc_rs, CHACHA20_POLY1305, 32, size, milliseconds);
    }
    out
}
