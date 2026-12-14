// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Names for the writer: what a name may be, its 8.3 alias, and the
//! long-name entries that go with it.
//!
//! The rules are Microsoft's FAT specification's, plus what Windows 11 was
//! measured to do on this project's reference volumes (see the Y4 design,
//! "Changes during build", F0): a name that is in one case per part and fits
//! 8.3 gets no long entry and the NT case bits; others get a long name and an
//! alias with `~1`..`~4`, or a hashed `XX1234~1` when the alias would be one
//! or two characters. The hash itself is ours: it only has to be valid and
//! unique in its folder.

use std::borrow::Cow;

use atlas_fs_core::error::{Error, Result};

use crate::cp437;
use crate::dir::{ATTR_LONG_NAME, ENTRY_LEN, short_checksum};

/// Longest long name, in UTF-16 units.
pub const MAX_NAME_UNITS: usize = 255;
/// Units of a name in one long-name entry.
const PER_ENTRY: usize = 13;
/// Byte offsets of the 13 UTF-16 units of a long-name entry.
const LFN_OFFSETS: [usize; PER_ENTRY] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

/// What the writer stores for a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// The long name's UTF-16 units; `None` when the 8.3 entry alone carries
    /// the name (with `nt_case`).
    pub long: Option<Vec<u16>>,
    /// The 11 bytes of the 8.3 entry.
    pub short: [u8; 11],
    /// Byte 12 of the 8.3 entry: `0x08` base lower case, `0x10` extension.
    pub nt_case: u8,
}

fn invalid(reason: &'static str) -> Error {
    Error::InvalidName {
        reason: Cow::Borrowed(reason),
    }
}

/// The byte code page 437 has for `c`. The one place a different OEM code
/// page would go.
pub fn oem_byte(c: char) -> Option<u8> {
    if c.is_ascii() {
        return u8::try_from(u32::from(c)).ok();
    }
    (0x80..=0xFFu8).find(|&b| cp437::decode(b) == c)
}

/// `c` in upper case, when that is one character.
fn upper(c: char) -> char {
    let mut it = c.to_uppercase();
    match (it.next(), it.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

/// True for the characters 8.3 names may hold (ASCII only; the rest are
/// looked up in the code page).
fn short_ascii_ok(c: char) -> bool {
    c.is_ascii_alphanumeric() || "$%'-_@~`!(){}^#&".contains(c)
}

const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

/// Checks `name` as a long name and returns its UTF-16 units.
///
/// Refused: empty names, `.` and `..`, a trailing dot or space, more than
/// 255 units, control characters, `" * / : < > ? \ |`, and the DOS device
/// names (`CON`, `NUL`, `COM1`..., with or without an extension).
pub fn check_long(name: &str) -> Result<Vec<u16>> {
    if name.is_empty() {
        return Err(invalid("the name is empty"));
    }
    if name == "." || name == ".." {
        return Err(invalid("a folder cannot be named . or .."));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(invalid("a name cannot end with a dot or a space"));
    }
    if name
        .chars()
        .any(|c| c < ' ' || "\"*/:<>?\\|".contains(c) || c == '\u{7F}')
    {
        return Err(invalid(
            "FAT names cannot hold control characters or \" * / : < > ? \\ |",
        ));
    }
    let units: Vec<u16> = name.encode_utf16().collect();
    if units.len() > MAX_NAME_UNITS {
        return Err(invalid("the name is longer than 255 characters"));
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    let numbered = |prefix: &str| {
        stem.strip_prefix(prefix).is_some_and(|d| {
            d.len() == 1
                && d.as_bytes()
                    .first()
                    .is_some_and(|b| (b'1'..=b'9').contains(b))
        })
    };
    if RESERVED.contains(&stem.as_str()) || numbered("COM") || numbered("LPT") {
        return Err(invalid("that name is reserved by Windows"));
    }
    Ok(units)
}

/// The 8.3 form of `name` when it needs no long entry: the 11 bytes and the
/// case bits.
fn fits_83(name: &str) -> Option<([u8; 11], u8)> {
    let dot = name.rfind('.');
    let (base, ext) = match dot {
        Some(0) => return None,
        Some(i) => (name.get(..i)?, name.get(i.saturating_add(1)..)?),
        None => (name, ""),
    };
    if base.is_empty() || base.chars().count() > 8 || ext.chars().count() > 3 {
        return None;
    }
    let mut out = [b' '; 11];
    let mut bits = 0u8;
    for (part, offset, bit, max) in [(base, 0usize, 0x08u8, 8usize), (ext, 8, 0x10, 3)] {
        let has_lower = part.chars().any(char::is_lowercase);
        let has_upper = part.chars().any(char::is_uppercase);
        if has_lower && has_upper {
            return None;
        }
        if has_lower {
            bits |= bit;
        }
        for (i, c) in part.chars().enumerate() {
            if i >= max {
                return None;
            }
            let u = upper(c);
            // A lower-case letter has to come back from its upper-case byte.
            let byte = if u.is_ascii() {
                if !short_ascii_ok(u) {
                    return None;
                }
                oem_byte(u)?
            } else {
                let byte = oem_byte(u)?;
                if has_lower && cp437::decode(byte).to_lowercase().next() != Some(c) {
                    return None;
                }
                byte
            };
            *out.get_mut(offset.saturating_add(i))? = byte;
        }
    }
    if out.first() == Some(&0xE5) {
        *out.first_mut()? = 0x05;
    }
    Some((out, bits))
}

/// A number from the name, for the hashed alias (FNV-1a over the units).
fn hash16(units: &[u16]) -> u16 {
    let mut h: u32 = 0x811C_9DC5;
    for &u in units {
        h = (h ^ u32::from(u)).wrapping_mul(0x0100_0193);
    }
    // Fold to 16 bits.
    u16::try_from((h >> 16) ^ (h & 0xFFFF)).unwrap_or(0)
}

/// One alias byte for `c`: upper case in the OEM page, or `_`.
fn alias_byte(c: char) -> (u8, bool) {
    let u = upper(c);
    if u.is_ascii() && !short_ascii_ok(u) {
        return (b'_', true);
    }
    match oem_byte(u) {
        Some(b) => (b, false),
        None => (b'_', true),
    }
}

/// Plans the storage of `name`: validates it, then picks the 8.3 entry.
/// `taken` says whether an alias (11 raw bytes) is already in the folder.
pub fn plan(name: &str, taken: &mut dyn FnMut(&[u8; 11]) -> bool) -> Result<Planned> {
    let units = check_long(name)?;
    if let Some((short, nt_case)) = fits_83(name) {
        if taken(&short) {
            return Err(Error::AlreadyExists {
                name: name.to_owned(),
            });
        }
        return Ok(Planned {
            long: None,
            short,
            nt_case,
        });
    }
    // Mixed case (`MiXed.Txt`): Windows keeps the long name and uses the name
    // in upper case as the alias, with no number.
    if let Some((short, _)) = fits_83(&name.to_uppercase())
        && !taken(&short)
    {
        return Ok(Planned {
            long: Some(units),
            short,
            nt_case: 0,
        });
    }
    // The alias: spaces and dots dropped, odd characters `_`, upper case.
    let (base, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (
            name.get(..i).unwrap_or(name),
            name.get(i.saturating_add(1)..).unwrap_or(""),
        ),
        _ => (name, ""),
    };
    let mut dropped = false;
    let mut base_bytes: Vec<u8> = Vec::new();
    for c in base.chars() {
        if c == ' ' || c == '.' {
            dropped = true;
        } else {
            base_bytes.push(alias_byte(c).0);
        }
    }
    let mut ext_bytes: Vec<u8> = Vec::new();
    for c in ext.chars() {
        if c == ' ' || c == '.' {
            continue;
        }
        if ext_bytes.len() < 3 {
            ext_bytes.push(alias_byte(c).0);
        }
    }
    if base_bytes.is_empty() {
        base_bytes.push(b'_');
    }
    let build = |stem: &[u8], tail: &[u8]| -> [u8; 11] {
        let mut out = [b' '; 11];
        let room = 8usize.saturating_sub(tail.len());
        for (slot, &b) in out.iter_mut().zip(stem.iter().take(room).chain(tail)) {
            *slot = b;
        }
        for (i, &b) in ext_bytes.iter().enumerate() {
            if let Some(slot) = out.get_mut(8usize.saturating_add(i)) {
                *slot = b;
            }
        }
        if out.first() == Some(&0xE5)
            && let Some(slot) = out.first_mut()
        {
            *slot = 0x05;
        }
        out
    };
    let numbered = |n: u32| {
        build(
            &base_bytes.iter().copied().take(6).collect::<Vec<_>>(),
            format!("~{n}").as_bytes(),
        )
    };
    let short_base = base_bytes.len() <= 2 && dropped;
    let mut chosen = None;
    if !short_base {
        chosen = (1..=4).map(numbered).find(|c| !taken(c));
    }
    if chosen.is_none() {
        let h = hash16(&units);
        let prefix: Vec<u8> = base_bytes.iter().copied().take(2).collect();
        let hex = format!("{h:04X}");
        let mut stem = prefix;
        stem.extend_from_slice(hex.as_bytes());
        chosen = (1..=9u32)
            .map(|n| build(&stem, format!("~{n}").as_bytes()))
            .find(|c| !taken(c));
    }
    if chosen.is_none() {
        // A folder this crowded still gets a name: Linux's numeric tails.
        let stem: Vec<u8> = base_bytes.iter().copied().take(6).collect();
        chosen = (5..=999_999u32)
            .map(|n| build(&stem, format!("~{n}").as_bytes()))
            .find(|c| !taken(c));
    }
    let Some(short) = chosen else {
        return Err(Error::NoSpace {
            needed: 1,
            free: 0,
            what: "no free short name",
        });
    };
    Ok(Planned {
        long: Some(units),
        short,
        nt_case: 0,
    })
}

/// The long-name entries of `units` for the 8.3 entry `short`, in the order
/// they lie on the disk (the highest ordinal first).
pub fn lfn_entries(units: &[u16], short: &[u8; 11]) -> Vec<[u8; ENTRY_LEN]> {
    let sum = short_checksum(short);
    let count = units.len().div_ceil(PER_ENTRY);
    let mut out = Vec::with_capacity(count);
    for ordinal in (1..=count).rev() {
        let mut e = [0u8; ENTRY_LEN];
        let mut seq = u8::try_from(ordinal).unwrap_or(0);
        if ordinal == count {
            seq |= 0x40;
        }
        if let Some(b) = e.get_mut(0) {
            *b = seq;
        }
        if let Some(b) = e.get_mut(11) {
            *b = ATTR_LONG_NAME;
        }
        if let Some(b) = e.get_mut(13) {
            *b = sum;
        }
        let first = ordinal.saturating_sub(1).saturating_mul(PER_ENTRY);
        for (k, &at) in LFN_OFFSETS.iter().enumerate() {
            let at_unit = first.saturating_add(k);
            let unit = match units.get(at_unit) {
                Some(&u) => u,
                None if units.len() == at_unit => 0,
                None => 0xFFFF,
            };
            if let Some(dst) = e.get_mut(at..at.saturating_add(2)) {
                dst.copy_from_slice(&unit.to_le_bytes());
            }
        }
        out.push(e);
    }
    out
}

/// The slots a name takes: its long entries and the 8.3 entry.
pub fn slots_for(planned: &Planned) -> usize {
    planned
        .long
        .as_ref()
        .map_or(1, |u| u.len().div_ceil(PER_ENTRY).saturating_add(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dir::{Lfn, Slot, classify};

    fn free() -> impl FnMut(&[u8; 11]) -> bool {
        |_| false
    }

    fn shown(p: &Planned) -> String {
        p.short.iter().map(|&b| cp437::decode(b)).collect()
    }

    #[test]
    fn names_that_fit_have_no_long_entry_and_the_case_bits() {
        let cases = [
            ("README.TXT", "README  TXT", 0x00),
            ("lower.txt", "LOWER   TXT", 0x18),
            ("lowerbas.TXT", "LOWERBASTXT", 0x08),
            ("UPPERBAS.txt", "UPPERBASTXT", 0x10),
            ("noextension", "NOEXTENS", 0x08),
        ];
        for (name, short, bits) in cases[..4].iter().copied() {
            let p = plan(name, &mut free()).unwrap();
            assert_eq!(p.long, None, "{name}");
            assert_eq!(shown(&p), short, "{name}");
            assert_eq!(p.nt_case, bits, "{name}");
        }
        // Nine characters do not fit.
        assert!(plan(cases[4].0, &mut free()).unwrap().long.is_some());
        let e = plan("caf\u{e9}.txt", &mut free()).unwrap();
        assert_eq!((e.long, e.short[3], e.nt_case), (None, 0x90, 0x18));
    }

    #[test]
    fn measured_windows_aliases() {
        let alias = |name: &str| shown(&plan(name, &mut free()).unwrap());
        assert_eq!(alias("MiXed.Txt"), "MIXED   TXT");
        assert_eq!(alias("long file name 1.txt"), "LONGFI~1TXT");
        assert_eq!(alias("a+b.txt"), "A_B~1   TXT");
        assert_eq!(alias(".hidden"), "HIDDEN~1   ");
        assert_eq!(alias("two.dots.txt"), "TWODOT~1TXT");
        assert_eq!(alias("long extension.html"), "LONGEX~1HTM");
        // Windows hashes at once when the stripped name is one or two characters.
        let p = plan("a b.txt", &mut free()).unwrap();
        assert!(
            shown(&p).starts_with("AB") && shown(&p).ends_with("~1TXT"),
            "{}",
            shown(&p)
        );
        assert_ne!(&p.short[2..6], b"    ");
        // Julian, 2026-12-03: code page 437, and `_` where it has no match.
        let u = plan("\u{dc}n\u{ef}code name \u{2713}.txt", &mut free()).unwrap();
        assert_eq!(
            &u.short[..8],
            &[0x9A, b'N', b'_', b'C', b'O', b'D', b'~', b'1']
        );
    }

    #[test]
    fn collisions_walk_through_tilde_numbers_then_a_hash() {
        let mut used: Vec<[u8; 11]> = Vec::new();
        let mut seen = Vec::new();
        for i in 0..40 {
            let name = format!("long file name {i}.txt");
            let p = plan(&name, &mut |s| used.contains(s)).unwrap();
            assert!(!used.contains(&p.short));
            used.push(p.short);
            seen.push(shown(&p));
        }
        assert_eq!(
            &seen[..4],
            ["LONGFI~1TXT", "LONGFI~2TXT", "LONGFI~3TXT", "LONGFI~4TXT"]
        );
        assert!(
            seen[4].starts_with("LO") && seen[4].ends_with("~1TXT"),
            "{}",
            seen[4]
        );
        let mut all = seen.clone();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 40);
        // Even with everything taken a name is found.
        let mut hits = 0u32;
        let p = plan("long file name.txt", &mut |_| {
            hits += 1;
            hits < 400
        })
        .unwrap();
        assert!(p.long.is_some());
    }

    #[test]
    fn a_taken_8_3_name_is_a_clash() {
        let mut taken = |s: &[u8; 11]| s == b"README  TXT";
        assert!(matches!(
            plan("readme.txt", &mut taken),
            Err(Error::AlreadyExists { .. })
        ));
    }

    #[test]
    fn bad_names_are_refused() {
        for bad in [
            "",
            ".",
            "..",
            "a.",
            "a ",
            "a:b",
            "a*",
            "a?",
            "a<b",
            "a>b",
            "a|b",
            "a\"b",
            "a/b",
            "a\\b",
            "tab\there",
            "con",
            "NUL.txt",
            "com1",
            "LPT9.log",
        ] {
            assert!(
                matches!(check_long(bad), Err(Error::InvalidName { .. })),
                "{bad:?}"
            );
        }
        assert!(check_long(&"x".repeat(256)).is_err());
        assert!(check_long(&"x".repeat(255)).is_ok());
        for fine in [
            "com10", "console", " lead", "a b", "\u{2713}", ".git", "a.b.c",
        ] {
            assert!(check_long(fine).is_ok(), "{fine:?}");
        }
    }

    #[test]
    fn long_entries_read_back_through_the_reader() {
        for len in [1usize, 12, 13, 14, 26, 27, 100, 255] {
            let name: String = (0..len)
                .map(|i| char::from(b'a' + u8::try_from(i % 26).unwrap()))
                .collect();
            let p = plan(&name, &mut free()).unwrap();
            let units = p
                .long
                .clone()
                .unwrap_or_else(|| name.encode_utf16().collect());
            let entries = lfn_entries(&units, &p.short);
            assert_eq!(
                entries.len() + 1,
                slots_for(&Planned {
                    long: Some(units.clone()),
                    ..p.clone()
                })
            );
            let mut lfn = Lfn::new();
            for e in &entries {
                assert_eq!(classify(&mut lfn, e), Slot::Long);
            }
            let mut out = String::new();
            assert!(lfn.name_into(&p.short, &mut out), "{len}");
            assert_eq!(out, name);
        }
    }
}
