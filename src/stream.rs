//! Raw (`sha256`) stamps of files and streams, read in fixed-size chunks so
//! a large file never has to fit in memory. The stamp is the same one the
//! core's `hash(bytes, Scheme::Raw)` makes: SHA-256 of the bytes unchanged.
//! c1 is not streamed: it needs the whole text, and the core owns it.

use crate::sha256::Sha256;
use crate::{Scheme, Stamp};
use std::io::{self, Read};
use std::path::Path;

/// Bytes read per chunk.
pub const CHUNK: usize = 256 * 1024;

/// The `sha256:` stamp of everything `r` yields.
pub fn raw_stamp(mut r: impl Read) -> io::Result<Stamp> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(Stamp {
        scheme: Scheme::Raw,
        digest: h.finish(),
    })
}

/// The `sha256:` stamp of a file, streamed.
pub fn raw_file(path: &Path) -> io::Result<Stamp> {
    if crate::velum::root::is_windows_device_path(&path.to_string_lossy()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing Windows device path '{}'", path.display()),
        ));
    }
    raw_stamp(std::fs::File::open(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash;

    #[test]
    fn streamed_equals_one_shot() {
        for n in [0, 1, 63, 64, 65, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 7] {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 % 251) as u8).collect();
            assert_eq!(
                raw_stamp(&data[..]).unwrap(),
                hash(&data, Scheme::Raw).unwrap(),
                "len {n}"
            );
        }
    }
}
