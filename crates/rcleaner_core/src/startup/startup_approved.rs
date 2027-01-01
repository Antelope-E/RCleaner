use serde::{Deserialize, Serialize};

/// Decoded state of a Windows `StartupApproved\Run` or `StartupApproved\StartupFolder` value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupApprovedState {
    pub enabled: bool,
    pub status_byte: u8,
    pub disabled_filetime: Option<u64>,
    pub raw_bytes: Vec<u8>,
}

/// Default Windows `StartupApproved` length (4-byte header + 8-byte FILETIME).
pub const STANDARD_STARTUP_APPROVED_LEN: usize = 12;

/// Decodes a Windows `StartupApproved` binary value (12-byte standard or variable-length >= 1).
///
/// Convention: an even first byte (`0x02`, `0x06`, ...) denotes enabled; an odd first byte
/// (`0x03`, `0x07`, ...) denotes disabled.
pub fn decode_startup_approved(bytes: &[u8]) -> Option<StartupApprovedState> {
    let &status_byte = bytes.first()?;
    let enabled = status_byte % 2 == 0;
    let disabled_filetime = if !enabled && bytes.len() >= STANDARD_STARTUP_APPROVED_LEN {
        let raw = u64::from_le_bytes([
            bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        ]);
        if raw > 0 { Some(raw) } else { None }
    } else {
        None
    };

    Some(StartupApprovedState {
        enabled,
        status_byte,
        disabled_filetime,
        raw_bytes: bytes.to_vec(),
    })
}

/// Encodes a standard 12-byte `StartupApproved` binary value:
/// - when `enabled == true`, normalizes `0x00`/`0x01` to `0x02`, clears the odd disabled bit,
///   and zeroes the trailing 8-byte disabled FILETIME (`out[4..12]`);
/// - when `enabled == false`, sets the odd disabled bit (`0x00` -> `0x03`) and writes
///   `filetime_when_disabled` if supplied.
pub fn encode_startup_approved(
    existing: Option<&[u8]>,
    enabled: bool,
    filetime_when_disabled: Option<u64>,
) -> Vec<u8> {
    let mut out = vec![0u8; STANDARD_STARTUP_APPROVED_LEN];
    if let Some(bytes) = existing {
        let copy_len = bytes.len().min(STANDARD_STARTUP_APPROVED_LEN);
        out[..copy_len].copy_from_slice(&bytes[..copy_len]);
    }

    let current = out[0];
    if enabled {
        out[0] = match current {
            0x00 | 0x01 => 0x02,
            b if b % 2 == 1 => {
                let cleared = b & !1;
                if cleared == 0 { 0x02 } else { cleared }
            }
            b => b,
        };
        out[4..12].fill(0);
    } else {
        out[0] = if current == 0x00 {
            0x03
        } else if current % 2 == 1 {
            current
        } else {
            current | 1
        };
        if let Some(ft) = filetime_when_disabled {
            out[4..12].copy_from_slice(&ft.to_le_bytes());
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_and_roundtrips_standard_12_byte_values() {
        let enabled_bytes = [0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let decoded = decode_startup_approved(&enabled_bytes).unwrap();
        assert!(decoded.enabled);
        assert_eq!(decoded.status_byte, 0x02);
        assert_eq!(decoded.disabled_filetime, None);

        let disabled = encode_startup_approved(Some(&enabled_bytes), false, Some(0x01DB_0000_0000_1234));
        assert_eq!(disabled[0], 0x03);
        let dec_dis = decode_startup_approved(&disabled).unwrap();
        assert!(!dec_dis.enabled);
        assert_eq!(dec_dis.disabled_filetime, Some(0x01DB_0000_0000_1234));

        // Idempotent disable preserves status and trailing bytes.
        let disabled_again = encode_startup_approved(Some(&disabled), false, None);
        assert_eq!(disabled_again, disabled);

        // Re-enabling flips 0x03 -> 0x02 and zeroes the disabled timestamp bytes [4..12].
        let re_enabled = encode_startup_approved(Some(&disabled), true, None);
        assert_eq!(re_enabled.len(), STANDARD_STARTUP_APPROVED_LEN);
        assert_eq!(re_enabled[0], 0x02);
        assert_eq!(&re_enabled[4..12], &[0u8; 8]);

        // Re-enabling legacy 0x01 or 0x00 normalizes cleanly to standard 0x02.
        let from_01 = [0x01, 0, 0, 0, 9, 8, 7, 6, 5, 4, 3, 2];
        let norm_01 = encode_startup_approved(Some(&from_01), true, None);
        assert_eq!(norm_01[0], 0x02);
        assert_eq!(&norm_01[4..12], &[0u8; 8]);
        assert_eq!(encode_startup_approved(Some(&[0x00]), true, None)[0], 0x02);

        // Idempotent enable keeps 0x02 unchanged.
        let re_enabled_again = encode_startup_approved(Some(&re_enabled), true, None);
        assert_eq!(re_enabled_again, re_enabled);
    }

    #[test]
    fn handles_0x06_0x07_and_variable_length_slices() {
        let src_06 = [0x06, 0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let dec = decode_startup_approved(&src_06).unwrap();
        assert!(dec.enabled);
        let dis = encode_startup_approved(Some(&src_06), false, Some(99));
        assert_eq!(dis.len(), STANDARD_STARTUP_APPROVED_LEN);
        assert_eq!(dis[0], 0x07);
        assert_eq!(&dis[1..4], &[0xAA, 0xBB, 0xCC]);
        assert_eq!(decode_startup_approved(&dis).unwrap().disabled_filetime, Some(99));
        let en = encode_startup_approved(Some(&dis), true, None);
        assert_eq!(en, src_06.to_vec());

        // Short slice is normalized to 12 bytes with zeroed FILETIME.
        let short_en = encode_startup_approved(Some(&[0x07, 0xAA, 0xBB, 0xCC, 0xDD]), true, None);
        assert_eq!(short_en.len(), STANDARD_STARTUP_APPROVED_LEN);
        assert_eq!(short_en[0], 0x02 + 0x04);
        assert_eq!(&short_en[4..12], &[0u8; 8]);

        assert!(decode_startup_approved(&[]).is_none());
    }

    #[test]
    fn creates_default_12_byte_value_when_missing() {
        let en = encode_startup_approved(None, true, None);
        assert_eq!(en.len(), STANDARD_STARTUP_APPROVED_LEN);
        assert_eq!(en[0], 0x02);

        let dis = encode_startup_approved(None, false, Some(42));
        assert_eq!(dis.len(), STANDARD_STARTUP_APPROVED_LEN);
        assert_eq!(dis[0], 0x03);
        assert_eq!(decode_startup_approved(&dis).unwrap().disabled_filetime, Some(42));
    }
}
