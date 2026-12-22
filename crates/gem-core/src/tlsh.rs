//! Pure-Rust Trend Micro TLSH (standard 128-bucket, T1) hashing.
//!
//! The implementation follows the reference TLSH algorithm and is strictly
//! deterministic. It never executes or loads input bytes and performs no
//! network access. Inputs below the TLSH minimum length or without enough
//! histogram variance return structured errors instead of panicking.

use std::fmt::{self, Display, Formatter, Write as _};

/// Minimum input length accepted by standard TLSH.
pub const TLSH_MIN_DATA_LENGTH: usize = 50;

/// Default cluster/neighbor distance threshold used by GEM.
pub const DEFAULT_TLSH_MAX_DISTANCE: u32 = 30;

const SLIDING_WINDOW_SIZE: usize = 5;
const BUCKETS: usize = 128;
const CODE_SIZE: usize = 32;
const RANGE_LVALUE: u32 = 256;
const RANGE_QRATIO: u32 = 16;
const LENGTH_MULT: u32 = 12;
const QRATIO_MULT: u32 = 12;

// Pearson's sample random table.
const V_TABLE: [u8; 256] = [
    1, 87, 49, 12, 176, 178, 102, 166, 121, 193, 6, 84, 249, 230, 44, 163, 14, 197, 213, 181, 161,
    85, 218, 80, 64, 239, 24, 226, 236, 142, 38, 200, 110, 177, 104, 103, 141, 253, 255, 50, 77,
    101, 81, 18, 45, 96, 31, 222, 25, 107, 190, 70, 86, 237, 240, 34, 72, 242, 20, 214, 244, 227,
    149, 235, 97, 234, 57, 22, 60, 250, 82, 175, 208, 5, 127, 199, 111, 62, 135, 248, 174, 169,
    211, 58, 66, 154, 106, 195, 245, 171, 17, 187, 182, 179, 0, 243, 132, 56, 148, 75, 128, 133,
    158, 100, 130, 126, 91, 13, 153, 246, 216, 219, 119, 68, 223, 78, 83, 88, 201, 99, 122, 11, 92,
    32, 136, 114, 52, 10, 138, 30, 48, 183, 156, 35, 61, 26, 143, 74, 251, 94, 129, 162, 63, 152,
    170, 7, 115, 167, 241, 206, 3, 150, 55, 59, 151, 220, 90, 53, 23, 131, 125, 173, 15, 238, 79,
    95, 89, 16, 105, 137, 225, 224, 217, 160, 37, 123, 118, 73, 2, 157, 46, 116, 9, 145, 134, 228,
    207, 212, 202, 215, 69, 229, 27, 188, 67, 124, 168, 252, 42, 4, 29, 108, 21, 247, 19, 205, 39,
    203, 233, 40, 186, 147, 198, 192, 155, 33, 164, 191, 98, 204, 165, 180, 117, 76, 140, 36, 210,
    172, 41, 54, 159, 8, 185, 232, 113, 196, 231, 47, 146, 120, 51, 65, 28, 144, 254, 221, 93, 189,
    194, 139, 112, 43, 71, 109, 184, 209,
];

// Reference topval table for logarithm-like length capturing.
const TOPVAL: [u64; 170] = [
    1, 2, 3, 5, 7, 11, 17, 25, 38, 57, 86, 129, 194, 291, 437, 656, 854, 1110, 1443, 1876, 2439,
    3171, 3475, 3823, 4205, 4626, 5088, 5597, 6157, 6772, 7450, 8195, 9014, 9916, 10907, 11998,
    13198, 14518, 15970, 17567, 19323, 21256, 23382, 25720, 28292, 31121, 34233, 37656, 41422,
    45564, 50121, 55133, 60646, 66711, 73382, 80721, 88793, 97672, 107439, 118183, 130002, 143002,
    157302, 173032, 190335, 209369, 230306, 253337, 278670, 306538, 337191, 370911, 408002, 448802,
    493682, 543050, 597356, 657091, 722800, 795081, 874589, 962048, 1058252, 1164078, 1280486,
    1408534, 1549388, 1704327, 1874759, 2062236, 2268459, 2495305, 2744836, 3019320, 3321252,
    3653374, 4018711, 4420582, 4862641, 5348905, 5883796, 6472176, 7119394, 7831333, 8614467,
    9475909, 10423501, 11465851, 12612437, 13873681, 15261050, 16787154, 18465870, 20312458,
    22343706, 24578077, 27035886, 29739474, 32713425, 35984770, 39583245, 43541573, 47895730,
    52685306, 57953837, 63749221, 70124148, 77136564, 84850228, 93335252, 102668779, 112935659,
    124229227, 136652151, 150317384, 165349128, 181884040, 200072456, 220079703, 242087671,
    266296456, 292926096, 322218735, 354440623, 389884688, 428873168, 471760495, 518936559,
    570830240, 627913311, 690704607, 759775136, 835752671, 919327967, 1011260767, 1112386880,
    1223623232, 1345985727, 1480584256, 1628642751, 1791507135, 1970657856, 2167723648, 2384496256,
    2622945920, 2885240448, 3173764736, 3491141248, 3840255616, 4224281216,
];

/// Structured TLSH failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlshError {
    /// Input was shorter than the standard 50-byte minimum.
    TooShort { length: usize, minimum: usize },
    /// The histogram did not have enough variance to produce a valid digest.
    InsufficientVariance { nonzero_buckets: usize },
    /// A hash string was malformed or not a standard T1/128-bucket digest.
    InvalidHash { detail: String },
}

impl TlshError {
    /// Stable machine-readable reason code for reports.
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::TooShort { .. } => "input_too_small",
            Self::InsufficientVariance { .. } => "insufficient_variance",
            Self::InvalidHash { .. } => "invalid_tlsh",
        }
    }
}

impl Display for TlshError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { length, minimum } => write!(
                formatter,
                "input length {length} bytes is below TLSH minimum of {minimum} bytes"
            ),
            Self::InsufficientVariance { nonzero_buckets } => write!(
                formatter,
                "TLSH histogram has insufficient variance ({nonzero_buckets} non-zero buckets)"
            ),
            Self::InvalidHash { detail } => write!(formatter, "invalid TLSH hash: {detail}"),
        }
    }
}

impl std::error::Error for TlshError {}

/// Parsed TLSH digest components for one standard 128-bucket digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTlsh {
    pub checksum: u8,
    pub lvalue: u8,
    pub q1_ratio: u8,
    pub q2_ratio: u8,
    pub code: [u8; CODE_SIZE],
}

/// Compute a standard TLSH digest (`T1` + 70 uppercase hex characters).
///
/// Returns [`TlshError::TooShort`] for inputs shorter than 50 bytes and
/// [`TlshError::InsufficientVariance`] when quartile/histogram variance is too
/// low to form a meaningful digest.
pub fn tlsh_hash(bytes: &[u8]) -> Result<String, TlshError> {
    if bytes.len() < TLSH_MIN_DATA_LENGTH {
        return Err(TlshError::TooShort {
            length: bytes.len(),
            minimum: TLSH_MIN_DATA_LENGTH,
        });
    }

    let mut buckets = [0_u32; BUCKETS];
    let mut window = [0_u8; SLIDING_WINDOW_SIZE];
    let mut checksum = 0_u8;

    for (index, byte) in bytes.iter().enumerate() {
        let slot = index % SLIDING_WINDOW_SIZE;
        if let Some(entry) = window.get_mut(slot) {
            *entry = *byte;
        }
        if index < SLIDING_WINDOW_SIZE - 1 {
            continue;
        }
        let at = |offset: usize| -> u8 {
            let position =
                (slot + SLIDING_WINDOW_SIZE - (offset % SLIDING_WINDOW_SIZE)) % SLIDING_WINDOW_SIZE;
            window.get(position).copied().unwrap_or(0)
        };
        let a0 = at(0);
        let a1 = at(1);
        let a2 = at(2);
        let a3 = at(3);
        let a4 = at(4);
        checksum = fast_b_mapping(1, a0, a1, checksum);
        increment_bucket(&mut buckets, 49, a0, a1, a2);
        increment_bucket(&mut buckets, 12, a0, a1, a3);
        increment_bucket(&mut buckets, 178, a0, a2, a3);
        increment_bucket(&mut buckets, 166, a0, a2, a4);
        increment_bucket(&mut buckets, 84, a0, a1, a4);
        increment_bucket(&mut buckets, 230, a0, a3, a4);
    }

    let mut sorted = buckets;
    sorted.sort_unstable();
    let q1 = sorted.get(31).copied().unwrap_or(0);
    let q2 = sorted.get(63).copied().unwrap_or(0);
    let q3 = sorted.get(95).copied().unwrap_or(0);
    let nonzero_buckets = buckets.iter().filter(|value| **value > 0).count();
    if q3 == 0 || nonzero_buckets <= BUCKETS / 2 {
        return Err(TlshError::InsufficientVariance { nonzero_buckets });
    }

    let mut code = [0_u8; CODE_SIZE];
    for (index, slot) in code.iter_mut().enumerate() {
        let mut value = 0_u8;
        for j in 0..4 {
            let bucket_index = index * 4 + j;
            let count = buckets.get(bucket_index).copied().unwrap_or(0);
            let bits = if q3 < count {
                3_u8
            } else if q2 < count {
                2_u8
            } else if q1 < count {
                1_u8
            } else {
                0_u8
            };
            let shift = (j * 2) as u32;
            value = value.wrapping_add(bits.wrapping_shl(shift));
        }
        *slot = value;
    }

    let lvalue = l_capturing(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    let q1_ratio = ((u64::from(q1) * 100 / u64::from(q3)) % u64::from(RANGE_QRATIO)) as u8;
    let q2_ratio = ((u64::from(q2) * 100 / u64::from(q3)) % u64::from(RANGE_QRATIO)) as u8;
    let q_byte = (q1_ratio & 0x0f) | ((q2_ratio & 0x0f) << 4);

    let mut output = String::with_capacity(2 + 70);
    output.push_str("T1");
    for byte in [swap_byte(checksum), swap_byte(lvalue), swap_byte(q_byte)] {
        let _ = write!(output, "{byte:02X}");
    }
    for byte in code.iter().rev() {
        let _ = write!(output, "{byte:02X}");
    }
    Ok(output)
}

/// Parse and validate a standard TLSH digest string.
///
/// Both the modern `T1` prefix and the legacy unprefixed 70-character form are
/// accepted. Other `T` prefixes and non-hex characters are rejected.
pub fn parse_tlsh(hash: &str) -> Result<ParsedTlsh, TlshError> {
    let hex = if let Some(rest) = hash.strip_prefix("T1") {
        rest
    } else if hash.starts_with('T') {
        return Err(TlshError::InvalidHash {
            detail: "only T1 (128-bucket, one-byte checksum) TLSH digests are supported"
                .to_string(),
        });
    } else {
        hash
    };
    if hex.len() != 70 {
        return Err(TlshError::InvalidHash {
            detail: format!(
                "expected 70 hexadecimal characters after optional T1 prefix, found {}",
                hex.len()
            ),
        });
    }

    let mut decoded = [0_u8; 35];
    let raw = hex.as_bytes();
    for (index, slot) in decoded.iter_mut().enumerate() {
        let high_offset = index * 2;
        let low_offset = high_offset + 1;
        let high = raw
            .get(high_offset)
            .copied()
            .and_then(hex_nibble)
            .ok_or_else(|| TlshError::InvalidHash {
                detail: format!("invalid hex character at position {high_offset}"),
            })?;
        let low = raw
            .get(low_offset)
            .copied()
            .and_then(hex_nibble)
            .ok_or_else(|| TlshError::InvalidHash {
                detail: format!("invalid hex character at position {low_offset}"),
            })?;
        *slot = (high << 4) | low;
    }

    let checksum = swap_byte(decoded.first().copied().unwrap_or(0));
    let lvalue = swap_byte(decoded.get(1).copied().unwrap_or(0));
    let q_byte = swap_byte(decoded.get(2).copied().unwrap_or(0));
    let q1_ratio = q_byte & 0x0f;
    let q2_ratio = (q_byte >> 4) & 0x0f;
    let mut code = [0_u8; CODE_SIZE];
    for (index, slot) in code.iter_mut().enumerate() {
        let source = 34_usize.saturating_sub(index);
        *slot = decoded.get(source).copied().unwrap_or(0);
    }

    Ok(ParsedTlsh {
        checksum,
        lvalue,
        q1_ratio,
        q2_ratio,
        code,
    })
}

/// Compute the deterministic standard TLSH distance between two digests.
///
/// `0` means identical digests. Length, quartile-ratio, checksum, and histogram
/// code differences are combined using the reference TLSH weights.
pub fn tlsh_distance(left: &str, right: &str) -> Result<u32, TlshError> {
    let a = parse_tlsh(left)?;
    let b = parse_tlsh(right)?;
    Ok(parsed_tlsh_distance(&a, &b))
}

fn parsed_tlsh_distance(a: &ParsedTlsh, b: &ParsedTlsh) -> u32 {
    let mut diff = 0_u32;

    let length_diff = mod_diff(u32::from(a.lvalue), u32::from(b.lvalue), RANGE_LVALUE);
    if length_diff == 1 {
        diff = diff.saturating_add(1);
    } else if length_diff > 1 {
        diff = diff.saturating_add(length_diff.saturating_mul(LENGTH_MULT));
    }

    let q1_diff = mod_diff(u32::from(a.q1_ratio), u32::from(b.q1_ratio), RANGE_QRATIO);
    if q1_diff <= 1 {
        diff = diff.saturating_add(q1_diff);
    } else {
        diff = diff.saturating_add(q1_diff.saturating_sub(1).saturating_mul(QRATIO_MULT));
    }

    let q2_diff = mod_diff(u32::from(a.q2_ratio), u32::from(b.q2_ratio), RANGE_QRATIO);
    if q2_diff <= 1 {
        diff = diff.saturating_add(q2_diff);
    } else {
        diff = diff.saturating_add(q2_diff.saturating_sub(1).saturating_mul(QRATIO_MULT));
    }

    if a.checksum != b.checksum {
        diff = diff.saturating_add(1);
    }

    for (left, right) in a.code.iter().zip(b.code.iter()) {
        diff = diff.saturating_add(byte_distance(*left, *right));
    }
    diff
}

fn byte_distance(left: u8, right: u8) -> u32 {
    let mut diff = 0_u32;
    for shift in [6_u32, 4, 2, 0] {
        let a = (left >> shift) & 0x03;
        let b = (right >> shift) & 0x03;
        let pair = a.abs_diff(b);
        diff = diff.saturating_add(match pair {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 6,
        });
    }
    diff
}

fn mod_diff(x: u32, y: u32, range: u32) -> u32 {
    let (direct, wrapped) = if y > x {
        (
            y.saturating_sub(x),
            x.saturating_add(range).saturating_sub(y),
        )
    } else {
        (
            x.saturating_sub(y),
            y.saturating_add(range).saturating_sub(x),
        )
    };
    direct.min(wrapped)
}

fn l_capturing(length: u64) -> u8 {
    if length == 0 {
        return 0;
    }
    let mut low = 0_usize;
    let mut high = TOPVAL.len().saturating_sub(1);
    while low < high {
        let middle = low + (high - low) / 2;
        let boundary = TOPVAL.get(middle).copied().unwrap_or(u64::MAX);
        if boundary >= length {
            high = middle;
        } else {
            low = middle.saturating_add(1);
        }
    }
    u8::try_from(low).unwrap_or(u8::MAX)
}

fn increment_bucket(buckets: &mut [u32; BUCKETS], salt: u8, a: u8, b: u8, c: u8) {
    let index = usize::from(fast_b_mapping(salt, a, b, c));
    if let Some(bucket) = buckets.get_mut(index) {
        *bucket = bucket.saturating_add(1);
    }
}

fn fast_b_mapping(salt: u8, i: u8, j: u8, k: u8) -> u8 {
    let first = v_lookup(salt ^ i);
    let second = v_lookup(first ^ j);
    v_lookup(second ^ k)
}

fn v_lookup(index: u8) -> u8 {
    V_TABLE.get(usize::from(index)).copied().unwrap_or(0)
}

fn swap_byte(byte: u8) -> u8 {
    ((byte & 0x0f) << 4) | ((byte & 0xf0) >> 4)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]
    use super::*;

    fn deterministic_bytes(length: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        let mut output = Vec::with_capacity(length);
        for _ in 0..length {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            output.push((state >> 33) as u8);
        }
        output
    }

    #[test]
    fn matches_reference_vectors() {
        assert_eq!(
            tlsh_hash(&deterministic_bytes(100, 1)).expect("hash"),
            tlsh_hash(&deterministic_bytes(100, 1)).expect("hash")
        );
        assert!(
            tlsh_hash(&deterministic_bytes(100, 1))
                .expect("hash")
                .starts_with("T1")
        );
        let hash = tlsh_hash(&(0_u8..=255).collect::<Vec<_>>()).expect("hash");
        assert_eq!(
            hash,
            "T1DBD09524A6514D7D1F175ADC504E44DF554FCDE301C5002517F146D1C510194440ED1D"
        );
    }

    #[test]
    fn rejects_small_and_low_variance_inputs() {
        let short = tlsh_hash(b"too small").expect_err("short input");
        assert_eq!(short.reason_code(), "input_too_small");
        assert_eq!(
            short,
            TlshError::TooShort {
                length: 9,
                minimum: 50
            }
        );

        let constant = tlsh_hash(&[0_u8; 128]).expect_err("constant input");
        assert_eq!(constant.reason_code(), "insufficient_variance");
        assert!(matches!(constant, TlshError::InsufficientVariance { .. }));
    }

    #[test]
    fn parses_prefix_and_legacy_forms_and_computes_distance() {
        let bytes = deterministic_bytes(1024, 42);
        let digest = tlsh_hash(&bytes).expect("hash");
        assert_eq!(digest.len(), 72);
        let parsed = parse_tlsh(&digest).expect("parse");
        let legacy = digest.strip_prefix("T1").expect("prefix");
        assert_eq!(parse_tlsh(legacy).expect("legacy parse"), parsed);
        assert_eq!(tlsh_distance(&digest, &digest).expect("distance"), 0);
        assert!(parse_tlsh("T2").is_err());
        assert!(parse_tlsh("not-a-hash").is_err());
    }
}
