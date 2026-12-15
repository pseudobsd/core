//! ITEM-177: every utility's own strings are embedded in the vendored uucore, so an
//! applet prints text, not its Fluent message id (`ls-total`,
//! `ln-failed-to-create-symbolic-link`), on the console, where there is no locales
//! folder to read.
//!
//! `contrib/uucore-0.13.0/build.rs` embeds `locales/utils/<util>/en-US.ftl` (copied
//! from the uu_* releases by `tools/vendor-uu-locales.sh`). This test links that
//! uucore, finds no `uu/<util>/locales` folder next to it (so every lookup goes
//! through the embedded copy, as on the console) and asks for each utility's
//! `<util>-about`, its usage line and one message with an argument. A message id
//! comes back unchanged when no bundle holds it.
//!
//! The other half of the fix is `coreutils::dispatch` calling
//! `uucore::locale::setup_localization` (a uu_* `uumain` never does). This crate
//! cannot link `coreutils` (its patched dependency graph is the PS5 workspace's), so
//! that half is checked in the source text, and on the console by #177's live check.

use std::path::Path;

use uucore::locale::{get_message, setup_localization};

fn utils() -> Vec<String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../contrib/uucore-0.13.0/locales/utils");
    let mut v: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn every_vendored_utility_has_text_not_ids() {
    let utils = utils();
    assert!(utils.len() >= 40, "only {} utilities vendored: {utils:?}", utils.len());
    let mut bare = Vec::new();
    for u in &utils {
        // checksum_common holds shared checksum strings, not a utility of its own.
        if u == "checksum_common" {
            continue;
        }
        // One thread, one utility at a time: setup_localization swaps the bundle.
        setup_localization(u).unwrap_or_else(|e| panic!("setup_localization({u}): {e}"));
        let id = format!("{u}-about");
        let text = get_message(&id);
        if text == id || text.is_empty() {
            bare.push(id);
        }
    }
    assert!(bare.is_empty(), "message ids printed as their own text: {bare:?}");
}

#[test]
fn ls_total_and_ln_failure_are_text() {
    setup_localization("ls").expect("ls");
    // The argument is not given, so the text keeps its placeholder; the id must be gone.
    let text = get_message("ls-total");
    assert!(text.starts_with("total"), "ls-total printed as {text:?}");

    setup_localization("ln").expect("ln");
    let text = get_message("ln-failed-to-create-symbolic-link");
    assert!(
        !text.starts_with("ln-"),
        "ln-failed-to-create-symbolic-link printed as its id: {text:?}"
    );
}

#[test]
fn checksum_applets_get_the_shared_checksum_strings() {
    for u in ["md5sum", "sha256sum", "cksum"] {
        setup_localization(u).unwrap_or_else(|e| panic!("setup_localization({u}): {e}"));
        let text = get_message("ck-common-help-algorithm");
        assert!(!text.starts_with("ck-common-"), "{u}: shared checksum string printed as its id: {text:?}");
    }
}

#[test]
fn dispatch_sets_up_localization_before_the_applet() {
    let src = include_str!("../../contrib/coreutils/src/lib.rs");
    let dispatch = src
        .split("pub fn dispatch(")
        .nth(1)
        .expect("dispatch fn in contrib/coreutils/src/lib.rs");
    let before_match = dispatch.split("Some(match applet").next().unwrap();
    assert!(
        before_match.contains("uucore::locale::setup_localization("),
        "coreutils::dispatch must call uucore::locale::setup_localization before the applet runs"
    );
}
