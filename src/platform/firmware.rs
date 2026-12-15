//! Firmware check at start (ITEM-258): read the console's firmware version
//! once, log it to klog, and warn when it is not the one psshd has run on.
//!
//! psshd has run on PS5 firmware 13.60 only (`fw=0x13600007`,
//! `docs/records/dynlib-probe-124-7.md`). Other firmware is not refused
//! (Decision 1 of ITEM-258, decided 2026-12-14: log + warn): the spawn loader
//! already refuses cleanly when its fixed breakpoint offset does not match
//! (`procspawn/loader.rs`, `bp B3`), so the logged version is what makes
//! such a failure diagnosable.
//!
//! The version word is the kernel's `0xMMmm....` form: the top byte is the
//! major and the next byte the minor, each written as hex digits
//! (`0x13600007` is 13.60). Only those two bytes are compared; the low
//! half differs between builds of one release.

/// The firmware psshd has run on: PS5 13.60, compared on the top 16 bits.
pub const TESTED: u32 = 0x1360_0000;

/// The bits of the version word that name the release (major.minor).
const RELEASE_MASK: u32 = 0xffff_0000;

/// True when `fw` is the release psshd has run on (PS5 13.60).
pub fn is_tested(fw: u32) -> bool {
    fw & RELEASE_MASK == TESTED
}

/// `fw` as `MM.mm` (`0x13600007` -> `13.60`).
pub fn release(fw: u32) -> String {
    format!("{:x}.{:02x}", fw >> 24, (fw >> 16) & 0xff)
}

/// The klog lines for `fw`: the version line always, then a warning line
/// when it is not the tested release.
pub fn report(fw: u32) -> (String, Option<String>) {
    // 0 is no release at all: say the read failed rather than print "0.00".
    let line = if fw == 0 {
        "psshd: firmware unreadable (0x00000000)".to_string()
    } else {
        format!("psshd: firmware 0x{:08x} ({})", fw, release(fw))
    };
    let warn = if fw == 0 {
        Some(format!(
            "psshd: warning: firmware unknown; psshd has run on PS5 {} only, \
             spawned programs may fail",
            release(TESTED)
        ))
    } else if is_tested(fw) {
        None
    } else {
        Some(format!(
            "psshd: warning: firmware {} is untested; psshd has run on PS5 {} only, \
             spawned programs may fail",
            release(fw),
            release(TESTED)
        ))
    };
    (line, warn)
}

/// Read the version once and write its klog lines. PS5 only; a host build
/// has no console firmware and logs nothing.
pub fn log_at_start() {
    #[cfg(target_vendor = "sie")]
    {
        let (line, warn) = report(ps5::fw_version());
        super::klog(&line);
        if let Some(w) = warn {
            super::klog(&w);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tested_firmware_logs_without_warning() {
        let (line, warn) = report(0x1360_0007);
        assert_eq!(line, "psshd: firmware 0x13600007 (13.60)");
        assert_eq!(warn, None);
        assert!(is_tested(0x1360_0000));
        assert!(is_tested(0x1360_ffff));
    }

    #[test]
    fn other_firmware_warns() {
        // 0x14020001 is the PS4's reading (14.02 + GoldHEN), used here only as
        // a word that is not 13.60; no PS5 has been read on 14.02.
        for (fw, rel) in [
            (0x1402_0001u32, "14.02"),
            (0x1300_0000, "13.00"),
            (0x1500_0000, "15.00"),
            (0x1361_0000, "13.61"),
        ] {
            let (line, warn) = report(fw);
            assert_eq!(line, format!("psshd: firmware 0x{:08x} ({})", fw, rel));
            let w = warn.unwrap_or_else(|| panic!("no warning for 0x{fw:08x}"));
            assert_eq!(
                w,
                format!(
                    "psshd: warning: firmware {} is untested; psshd has run on PS5 13.60 only, \
                     spawned programs may fail",
                    rel
                )
            );
        }
    }

    #[test]
    fn unreadable_firmware_says_so_and_warns() {
        let (line, warn) = report(0);
        assert_eq!(line, "psshd: firmware unreadable (0x00000000)");
        assert_eq!(
            warn.as_deref(),
            Some(
                "psshd: warning: firmware unknown; psshd has run on PS5 13.60 only, \
                 spawned programs may fail"
            )
        );
    }
}
