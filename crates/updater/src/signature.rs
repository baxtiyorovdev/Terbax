//! Verification of the detached GPG signature on `SHA256SUMS.txt`.
//!
//! Only one signer is ever valid, so this reads just the one packet layout that
//! `packaging/linux/sign_artifacts.sh` produces (v4, binary document, Ed25519,
//! SHA-512) and rejects everything else instead of implementing OpenPGP.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::{digest, signature};

/// Raw Ed25519 point of the Terbax release key, fingerprint
/// `8B62 FEC6 BF00 4C40 0897 53CD 8A78 3C8D 9FD0 0196`.
/// Kept in sync with `packaging/linux/terbax-release-public.asc` by a unit test.
const RELEASE_KEY: [u8; 32] = [
    0x42, 0x8A, 0x68, 0xD8, 0x71, 0x9D, 0xD8, 0x77, 0x1C, 0xD7, 0xA1, 0x0E, 0x1A, 0xB8, 0x97, 0x12,
    0x7C, 0xA9, 0x23, 0x8A, 0x39, 0x43, 0xCC, 0xC3, 0x72, 0x9E, 0xFB, 0x38, 0x19, 0xFC, 0xAA, 0x6E,
];

const TAG_SIGNATURE: u8 = 2;
const VERSION_4: u8 = 4;
const TYPE_BINARY: u8 = 0x00;
const ALGO_EDDSA: u8 = 22;
const HASH_SHA512: u8 = 10;

/// Returns `true` when `armored` is a valid release-key signature over `message`.
#[must_use]
pub fn verify_release_signature(message: &[u8], armored: &str) -> bool {
    verify_with_key(&RELEASE_KEY, message, armored).is_some()
}

fn verify_with_key(key: &[u8; 32], message: &[u8], armored: &str) -> Option<()> {
    let packet = dearmor(armored, "SIGNATURE")?;
    let mut reader = Reader(packet.as_slice());
    let body = reader.packet(TAG_SIGNATURE)?;
    if !reader.0.is_empty() {
        return None;
    }

    let mut reader = Reader(body);
    let header = reader.take(4)?;
    if header != [VERSION_4, TYPE_BINARY, ALGO_EDDSA, HASH_SHA512] {
        return None;
    }
    let hashed_len = reader.u16()?;
    reader.take(hashed_len)?;
    let hashed_part = body.get(..6 + hashed_len)?;
    let unhashed_len = reader.u16()?;
    reader.take(unhashed_len)?;
    reader.take(2)?; // Leading hash bytes: only a hint, the signature covers the hash.

    let mut raw = [0; 64];
    let (r, s) = raw.split_at_mut(32);
    reader.scalar(r)?;
    reader.scalar(s)?;
    if !reader.0.is_empty() {
        return None;
    }

    // RFC 4880, 5.2.4: document, hashed part, then a trailer with its length.
    let mut hash = digest::Context::new(&digest::SHA512);
    hash.update(message);
    hash.update(hashed_part);
    hash.update(&[VERSION_4, 0xFF]);
    hash.update(&u32::try_from(hashed_part.len()).ok()?.to_be_bytes());

    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(hash.finish().as_ref(), &raw)
        .ok()
}

/// Decodes one ASCII-armored block. The optional CRC line is not needed: any
/// corruption already fails signature verification.
fn dearmor(text: &str, kind: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN PGP {kind}-----");
    let end = format!("-----END PGP {kind}-----");
    let mut lines = text.lines().map(str::trim);
    lines.find(|line| *line == begin)?;
    // Armor headers end at the first blank line.
    lines.find(|line| line.is_empty())?;

    let mut encoded = String::new();
    for line in lines {
        if line == end {
            return STANDARD.decode(encoded).ok();
        }
        if !line.starts_with('=') {
            encoded.push_str(line);
        }
    }
    None
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }

    fn u16(&mut self) -> Option<usize> {
        let bytes = self.take(2)?;
        Some(usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
    }

    /// Reads an old-format packet with a one- or two-byte length, as GnuPG writes.
    fn packet(&mut self, tag: u8) -> Option<&'a [u8]> {
        let first = self.take(1)?[0];
        if first & 0b1100_0000 != 0b1000_0000 || (first >> 2) & 0x0F != tag {
            return None;
        }
        let len = match first & 0b11 {
            0 => usize::from(self.take(1)?[0]),
            1 => self.u16()?,
            _ => return None,
        };
        self.take(len)
    }

    /// Reads a multi-precision integer into a fixed-width, left-padded buffer.
    fn scalar(&mut self, out: &mut [u8]) -> Option<()> {
        let bits = self.u16()?;
        let bytes = self.take(bits.div_ceil(8))?;
        let start = out.len().checked_sub(bytes.len())?;
        out[start..].copy_from_slice(bytes);
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::{RELEASE_KEY, Reader, dearmor, verify_release_signature, verify_with_key};

    const SUMS: &str = include_str!("../tests/data/SHA256SUMS.txt");
    const SIGNATURE: &str = include_str!("../tests/data/SHA256SUMS.txt.asc");
    const PUBLIC_KEY: &str = include_str!("../../../packaging/linux/terbax-release-public.asc");

    #[test]
    fn embedded_key_matches_published_key() {
        let packets = dearmor(PUBLIC_KEY, "PUBLIC KEY BLOCK").unwrap();
        let body = Reader(&packets).packet(6).unwrap();
        // The point is the final MPI, prefixed with 0x40 ("native" encoding).
        let (prefix, point) = body[body.len() - 33..].split_first().unwrap();
        assert_eq!(*prefix, 0x40);
        assert_eq!(point, RELEASE_KEY);
    }

    #[test]
    fn accepts_a_real_release() {
        assert!(verify_release_signature(SUMS.as_bytes(), SIGNATURE));
        // Checkouts and proxies may rewrite the armor's line endings.
        assert!(verify_release_signature(
            SUMS.as_bytes(),
            &SIGNATURE.replace('\n', "\r\n")
        ));
    }

    #[test]
    fn rejects_tampering() {
        let changed = SUMS.replacen('4', "5", 1);
        assert!(!verify_release_signature(changed.as_bytes(), SIGNATURE));
        assert!(!verify_release_signature(SUMS.as_bytes(), ""));
        assert!(!verify_release_signature(SUMS.as_bytes(), PUBLIC_KEY));

        let mut other_key = RELEASE_KEY;
        other_key[0] ^= 1;
        assert!(verify_with_key(&other_key, SUMS.as_bytes(), SIGNATURE).is_none());
    }

    #[test]
    fn never_panics_on_malformed_signatures() {
        for end in 0..SIGNATURE.len() {
            let cut = format!("{}\n-----END PGP SIGNATURE-----\n", &SIGNATURE[..end]);
            let _ = verify_release_signature(SUMS.as_bytes(), &cut);
        }
    }
}
