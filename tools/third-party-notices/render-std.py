#!/usr/bin/env python3
"""Render the Rust standard library section of docs/public/THIRD-PARTY-NOTICES (#267.3).

Run by tools/third-party-notices.sh only (never by --check); python3 standard library only.

  render-std.py <COPYRIGHT-library.html> <toolchain> <library Cargo.lock> <registry src>

COPYRIGHT-library.html is the pinned toolchain's own notices file for the standard library
(<sysroot>/share/doc/rust/COPYRIGHT-library.html); the lock is the library's own
(<sysroot>/lib/rustlib/src/rust/library/Cargo.lock), the one build-std builds from. cargo-about
cannot read the library's workspace (docs/records/third-party-notices-267.md, run `std`), so this
converts the HTML file to plain text: the in-tree files with their licenses and copyrights, then
the out-of-tree crates whose name is in the lock (the HTML file also lists the toolchain's tool
crates), each distinct notice text once, followed by the crates (and file names) that carry it.
A lock crate whose exact version the HTML file does not list gets its LICENSE*/COPYING*/NOTICE*
files from cargo's registry source cache (<registry src>, every `<index>/<name>-<version>/` under
it; build-std fetched them there); a crate found in neither exits 1.

Prints the section to stdout and one summary line to stderr. Exits 1 when the file does not
have the expected shape (no in-tree entries, no crates, or a crate without a name).
"""
import glob
import html
import os
import re
import sys


def clean(s):
    """Tag-free, entity-decoded, whitespace-collapsed text."""
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", s))).strip()


def main():
    src, toolchain, lockf, regsrc = sys.argv[1:5]
    doc = open(src, encoding="utf-8").read()
    lock = re.findall(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"\nsource = "registry',
                      open(lockf, encoding="utf-8").read())
    if not lock:
        sys.exit("render-std: no registry crates in %s" % lockf)
    lock_nv = {"%s-%s" % k for k in lock}
    head, sep, deps = doc.partition('<h2 id="out-of-tree-dependencies">')
    if not sep:
        sys.exit("render-std: no out-of-tree section in %s" % src)
    intree = head.partition('<h2 id="in-tree-files">')[2]
    if not intree:
        sys.exit("render-std: no in-tree section in %s" % src)

    # In-tree entries: nested <div> boxes; an inner box is an exception to its parent.
    entries = []  # (depth, path, licenses, copyrights)
    depth = 0
    cur = None
    tok = re.compile(r'<div style="border[^"]*">|</div>|<b>File/Directory:</b>(.*?)</p>'
                     r'|<b>License:</b>(.*?)</p>|<b>Copyright:</b>(.*?)</p>', re.S)
    for m in tok.finditer(intree):
        t = m.group(0)
        if t.startswith("<div"):
            depth += 1
        elif t == "</div>":
            depth -= 1
        elif m.group(1) is not None:
            paths = [clean(c) for c in re.findall(r"<code>(.*?)</code>", m.group(1), re.S)]
            cur = [depth, ", ".join(paths) or "(no path named)", [], []]
            entries.append(cur)
        elif cur is not None and m.group(2) is not None:
            cur[2].append(clean(m.group(2)))
        elif cur is not None and m.group(3) is not None:
            cur[3].append(clean(m.group(3)))
    if not entries:
        sys.exit("render-std: no in-tree entries")

    # Out-of-tree crates: one <h3> each, then URL, License and the notice files.
    crates = []  # (name, license, [(file, text)])
    for block in re.split(r"<h3>", deps)[1:]:
        name = clean(block.partition("</h3>")[0])
        name = re.sub(r"[^\x21-\x7e]+", " ", name).strip()  # the heading's package emoji
        if not name:
            sys.exit("render-std: a crate without a name")
        lic = re.search(r"<b>License:</b>(.*?)</p>", block, re.S)
        files = [(clean(f), html.unescape(t))
                 for f, t in re.findall(r"<summary><code>(.*?)</code></summary>\s*<pre>(.*?)</pre>",
                                        block, re.S)]
        crates.append((name, clean(lic.group(1)) if lic else "(not stated)", files))
    listed = {c[0] for c in crates}
    # Exactly the lock's crates (name-version); the HTML file also lists tool crates.
    crates = [c for c in crates if c[0] in lock_nv]
    if not crates:
        sys.exit("render-std: no out-of-tree crate of the library's lock")
    unlisted = sorted(lock_nv - listed)

    def registry(nv):
        """(license, [(file, text)]) from cargo's registry source cache, or None."""
        for d in sorted(glob.glob(os.path.join(regsrc, "*", nv)))[:1]:
            files = [(f, open(os.path.join(d, f), encoding="utf-8").read())
                     for f in sorted(os.listdir(d))
                     if re.match(r"(LICEN[CS]E|COPYING|NOTICE)", f, re.I)
                     and os.path.isfile(os.path.join(d, f))]
            m = re.search(r'^license\s*=\s*"([^"]*)"',
                          open(os.path.join(d, "Cargo.toml"), encoding="utf-8").read(), re.M)
            if files:
                return (m.group(1) if m else "(not stated)", files)
        return None

    # A lock crate the HTML file does not list: its own license files, or exit 1.
    for nv in unlisted:
        got = registry(nv)
        if got is None:
            sys.exit("render-std: %s is in the library's lock, not in %s, and has no license file"
                     " under %s" % (nv, os.path.basename(src), regsrc))
        crates.append((nv, got[0], got[1]))
    # A listed crate with no notice file: its own license files when build-std fetched it. cargo
    # fetches only the crates the build's target needs, so one not in the cache was not built
    # (e.g. fortanix-sgx-abi, SGX only); it stays listed with no text.
    nofile = []
    for i, (nv, lic, files) in enumerate(crates):
        if not files:
            got = registry(nv)
            if got is None:
                nofile.append(nv)
            else:
                crates[i] = (nv, lic, got[1])

    groups = {}  # text -> set of "crate (file)"
    for name, _, files in crates:
        for f, t in files:
            text = t.strip("\n").replace("\r\n", "\n")
            groups.setdefault(text, set()).add("%s (%s)" % (name, f))

    out = []
    w = out.append
    w("Rust standard library")
    w("=====================")
    w("")
    w("Every Rust program here is built with the Rust standard library compiled from source")
    w("(build-std) by the pinned toolchain %s. Its notices below are converted to plain" % toolchain)
    w("text from that toolchain's share/doc/rust/COPYRIGHT-library.html, which covers the whole")
    w("library; a program links only part of it.")
    w("")
    w("In-tree files (an indented entry is an exception to the entry above it):")
    w("")
    for d, path, lics, cps in entries:
        pad = "  " * d
        w("%s%s" % (pad, path))
        for lic in lics:
            w("%s  License: %s" % (pad, lic))
        for c in cps:
            w("%s  Copyright: %s" % (pad, c))
    w("")
    w("Out-of-tree crates of the library (%d), with their licenses:" % len(crates))
    if unlisted:
        w("(%s: in the library's Cargo.lock at a version COPYRIGHT-library.html does not list;"
          % ", ".join(unlisted))
        w("their notices are their own license files, from the crates' sources.)")
    w("")
    for name, lic, files in crates:
        w("  %s  %s%s" % (name, lic, "" if files else
                             "  (no notice file; not fetched by this build, so not linked)"))
    w("")
    w("Their notice texts, each distinct text once, followed by the crates (and files) that")
    w("carry it:")
    w("")
    for text in sorted(groups, key=lambda t: sorted(groups[t])[0]):
        w("-" * 72)
        w("Carried by:")
        for c in sorted(groups[text]):
            w("  %s" % c)
        w("")
        w(text)
        w("")
    sys.stdout.write("\n".join(out) + "\n")
    sys.stderr.write("render-std: %d in-tree entries, %d crates, %d distinct notice texts, %d lock"
                     " crates not listed, %d without a notice file\n"
                     % (len(entries), len(crates), len(groups), len(unlisted), len(nofile)))


main()
