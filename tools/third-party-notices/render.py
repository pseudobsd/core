#!/usr/bin/env python3
"""Render a generated crate section of docs/public/THIRD-PARTY-NOTICES (#267.2, #267.3).

Run by tools/third-party-notices.sh only (never by --check); python3 standard library only.

  render.py <tree.txt> <meta.json> <about.json> <root> <bins> [options]

  tree.txt   `cargo tree -e normal --no-dedupe --prefix depth --format '{p}'` output
  meta.json  `cargo metadata --no-deps --format-version 1`
  about.json `cargo about generate --format json`
  root       the checkout root (path crates under <root>/vendor/ belong to a by-hand section)
  bins       the PSEUDOBSD_BINS words; those naming a Cargo bin target are the roots

Options (a bundled package's section, #267.3; the core section uses none):
  --package NAME        heading and intro for that package instead of the core workspace's
  --platform DIR        path crates under DIR (default <root>/vendor) are the platform runtime:
                        left out here, listed in the platform section
  --own DIR NAMES       path crates under DIR whose name is in NAMES (comma-separated, the core
                        workspace's members) are PseudoBSD's own code: left out
  --platform-out FILE   write the left-out platform crates there, one `name version` per line

Prints the section to stdout and one summary line to stderr. Exits 1 when a shipped crate has no
license entry in about.json or no root is found (the notices would silently lose a crate).
"""
import json
import re
import sys


def main():
    tree_f, meta_f, about_f, root, bins = sys.argv[1:6]
    root = root.rstrip("/")
    package, platform, own_dir, own_names, platform_out = None, root + "/vendor", None, set(), None
    rest = sys.argv[6:]
    while rest:
        opt = rest.pop(0)
        if opt == "--package":
            package = rest.pop(0)
        elif opt == "--platform":
            platform = rest.pop(0).rstrip("/")
        elif opt == "--own":
            own_dir = rest.pop(0).rstrip("/")
            own_names = set(rest.pop(0).split(","))
        elif opt == "--platform-out":
            platform_out = rest.pop(0)
        else:
            sys.exit("render: unknown option %s" % opt)
    meta = json.load(open(meta_f))
    about = json.load(open(about_f))

    # Roots: the Cargo packages that build one of the shipped bins.
    wanted = bins.split()
    roots = {}
    for pkg in meta["packages"]:
        for t in pkg["targets"]:
            if "bin" in t["kind"] and t["name"] in wanted:
                roots[pkg["name"]] = t["name"]
    if not roots:
        sys.exit("render: no Cargo package builds any of: %s" % bins)
    members = {p["name"] for p in meta["packages"]}

    # Depth-0 sections of the roots; every line below belongs to the root above it.
    pat = re.compile(r"^(\d+)(\S+) v(\S+)(?: \(proc-macro\))?(?: \((.*?)\))?(?: \(\*\))?$")
    shipped = {}  # (name, version) -> source text ("" registry)
    cur = None
    for line in open(tree_f):
        line = line.rstrip("\n")
        if not line:
            continue
        m = pat.match(line)
        if not m:
            sys.exit("render: unparsed cargo tree line: %r" % line)
        depth, name, ver, src = int(m.group(1)), m.group(2), m.group(3), m.group(4) or ""
        if depth == 0:
            cur = name in roots
        if not cur:
            continue
        if name in members and src.startswith(root) and not src.startswith(platform + "/"):
            continue  # a workspace member: our own code, not a third-party notice
        if own_dir and name in own_names and (src + "/").startswith(own_dir + "/") \
                and not src.startswith(platform + "/"):
            continue  # the core runtime inside a package: PseudoBSD's own code
        shipped[(name, ver)] = src
    if not shipped:
        sys.exit("render: empty shipped set")

    # Path crates under vendor/ are the platform runtime, a by-hand section.
    vendor = {k for k, s in shipped.items() if s.startswith(platform + "/")}
    for k in vendor:
        del shipped[k]
    if platform_out:
        with open(platform_out, "w") as f:
            for name, ver in sorted(vendor):
                f.write("%s %s\n" % (name, ver))

    # Index about.json: crate (name, version) -> list of (license entry)
    have = {}
    for lic in about["licenses"]:
        for u in lic["used_by"]:
            c = u["crate"]
            have.setdefault((c["name"], c["version"]), []).append((lic, c))
    missing = sorted(k for k in shipped if k not in have)
    if missing:
        sys.exit("render: no license entry for %d shipped crates: %s" % (
            len(missing), ", ".join("%s %s" % k for k in missing[:10])))

    # Group by (license id, text); the crates of a group sorted by name and version.
    groups = {}
    meta_of = {}
    for k in shipped:
        for lic, c in have[k]:
            groups.setdefault((lic["id"], lic["name"], lic["text"]), set()).add(k)
            meta_of[k] = c

    reg = sum(1 for s in shipped.values() if s == "")
    git = sum(1 for s in shipped.values() if s.startswith("http") or s.startswith("git+"))
    pth = len(shipped) - reg - git
    out = []
    w = out.append
    if package is None:
        w("psshd workspace crates")
        w("======================")
        w("")
        w("The Rust crates linked into the shipped programs (%s), computed from the" % " ".join(sorted(roots)))
        w("dependency graph of the PS5 build with the `bundle` feature of init: %d crates,"
          % len(shipped))
        w("%d from crates.io, %d from git, %d local path crates under contrib/." % (reg, git, pth))
    else:
        w("Crates linked into %s (%s), computed from the dependency graph of its PS5 build:"
          % (package, " ".join(sorted(roots))))
        w("%d crates, %d from crates.io, %d from git, %d local path crates. The PseudoBSD runtime"
          % (len(shipped), reg, git, pth))
        w("and platform crates it also links are under the sections above.")
    w("Each license text below is followed by the crates that use it.")
    w("")
    for (lid, lname, text) in sorted(groups, key=lambda g: (g[0], g[2])):
        crates = sorted(groups[(lid, lname, text)])
        w("-" * 72)
        w("License: %s (%s)" % (lname, lid))
        w("")
        w("Used by:")
        for (name, ver) in crates:
            repo = meta_of[(name, ver)].get("repository") or ""
            w("  %s %s%s" % (name, ver, "  " + repo if repo else ""))
        w("")
        w(text.rstrip("\n").replace("\r\n", "\n"))
        w("")
    sys.stdout.write("\n".join(out) + "\n")
    sys.stderr.write("render%s: %d shipped crates (%d registry, %d git, %d path), %d license texts\n"
                     % ((" " + package) if package else "", len(shipped), reg, git, pth, len(groups)))


main()
