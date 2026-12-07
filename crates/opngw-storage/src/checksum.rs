//! Additional checksums S3 clients send (`x-amz-checksum-*` headers or trailers): CRC32, CRC32C,
//! CRC64NVME (the default of current AWS SDKs), SHA-1 and SHA-256, base64-encoded.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::digest;

/// A checksum algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// CRC32 (IEEE).
    Crc32,
    /// CRC32C (Castagnoli).
    Crc32c,
    /// CRC64NVME (Rocksoft), the default of AWS SDKs since early 2025.
    Crc64Nvme,
    /// SHA-1.
    Sha1,
    /// SHA-256.
    Sha256,
}

impl Algorithm {
    /// All, in the order headers are looked up.
    pub const ALL: [Self; 5] = [
        Self::Crc32,
        Self::Crc32c,
        Self::Crc64Nvme,
        Self::Sha1,
        Self::Sha256,
    ];

    /// The header (or trailer) carrying it.
    #[must_use]
    pub const fn header(self) -> &'static str {
        match self {
            Self::Crc32 => "x-amz-checksum-crc32",
            Self::Crc32c => "x-amz-checksum-crc32c",
            Self::Crc64Nvme => "x-amz-checksum-crc64nvme",
            Self::Sha1 => "x-amz-checksum-sha1",
            Self::Sha256 => "x-amz-checksum-sha256",
        }
    }

    /// The algorithm of a header name.
    #[must_use]
    pub fn from_header(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|a| a.header().eq_ignore_ascii_case(name))
    }
}

/// Computes a checksum over data written in pieces.
#[derive(Clone)]
pub enum Hasher {
    /// CRC32 state.
    Crc32(u32),
    /// CRC32C state.
    Crc32c(u32),
    /// CRC64NVME state.
    Crc64Nvme(u64),
    /// SHA-1 or SHA-256 state.
    Digest(Box<digest::Context>),
}

impl std::fmt::Debug for Hasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hasher")
    }
}

impl Hasher {
    /// A new hasher.
    #[must_use]
    pub fn new(algorithm: Algorithm) -> Self {
        match algorithm {
            Algorithm::Crc32 => Self::Crc32(!0),
            Algorithm::Crc32c => Self::Crc32c(!0),
            Algorithm::Crc64Nvme => Self::Crc64Nvme(!0),
            Algorithm::Sha1 => Self::Digest(Box::new(digest::Context::new(
                &digest::SHA1_FOR_LEGACY_USE_ONLY,
            ))),
            Algorithm::Sha256 => Self::Digest(Box::new(digest::Context::new(&digest::SHA256))),
        }
    }

    /// Adds data.
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Crc32(state) => *state = crc(&CRC32, *state, data),
            Self::Crc32c(state) => *state = crc(&CRC32C, *state, data),
            Self::Crc64Nvme(state) => *state = crc64(&CRC64NVME, *state, data),
            Self::Digest(context) => context.update(data),
        }
    }

    /// The checksum, base64-encoded as in the headers.
    #[must_use]
    pub fn finish(self) -> String {
        match self {
            Self::Crc32(state) | Self::Crc32c(state) => STANDARD.encode((!state).to_be_bytes()),
            Self::Crc64Nvme(state) => STANDARD.encode((!state).to_be_bytes()),
            Self::Digest(context) => STANDARD.encode(context.finish()),
        }
    }
}

const fn table(polynomial: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        #[allow(clippy::cast_possible_truncation)]
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 {
                polynomial ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const fn table64(polynomial: u64) -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 {
                polynomial ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32: [u32; 256] = table(0xEDB8_8320);
static CRC32C: [u32; 256] = table(0x82F6_3B78);
/// CRC-64/NVME, reflected (polynomial 0xAD93D23594C93659).
static CRC64NVME: [u64; 256] = table64(0x9A6C_9329_AC4B_C9B5);

fn crc(table: &[u32; 256], mut state: u32, data: &[u8]) -> u32 {
    for &byte in data {
        state = table[((state ^ u32::from(byte)) & 0xFF) as usize] ^ (state >> 8);
    }
    state
}

fn crc64(table: &[u64; 256], mut state: u64, data: &[u8]) -> u64 {
    for &byte in data {
        state = table[((state ^ u64::from(byte)) & 0xFF) as usize] ^ (state >> 8);
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum(algorithm: Algorithm, data: &[u8]) -> String {
        let mut hasher = Hasher::new(algorithm);
        let (a, b) = data.split_at(data.len() / 2);
        hasher.update(a);
        hasher.update(b);
        hasher.finish()
    }

    #[test]
    fn known_values() {
        // "123456789": CRC32 0xCBF43926, CRC32C 0xE3069283.
        assert_eq!(
            sum(Algorithm::Crc32, b"123456789"),
            STANDARD.encode(0xCBF4_3926u32.to_be_bytes())
        );
        assert_eq!(
            sum(Algorithm::Crc32c, b"123456789"),
            STANDARD.encode(0xE306_9283u32.to_be_bytes())
        );
        assert_eq!(
            sum(Algorithm::Sha256, b""),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
        assert_eq!(sum(Algorithm::Sha1, b"abc"), "qZk+NkcGgWq6PiVxeFDCbJzQ2J0=");
        // CRC-64/NVME check value 0xAE8B14860A799888.
        assert_eq!(
            sum(Algorithm::Crc64Nvme, b"123456789"),
            STANDARD.encode(0xAE8B_1486_0A79_9888u64.to_be_bytes())
        );
        assert_eq!(sum(Algorithm::Crc64Nvme, b"hello world"), "jSnVw/bqjr4=");
        assert_eq!(
            Algorithm::from_header("X-Amz-Checksum-CRC32C"),
            Some(Algorithm::Crc32c)
        );
    }
}
