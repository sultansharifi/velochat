#!/usr/bin/env python3
"""Fail when a stable release exists for an OpenMLS crate we pin as a
release candidate.

Production needs stable OpenMLS releases (SECURITY_TEST_RESULTS, "OpenMLS
advisories"). This runs weekly in CI: a red run means it is time to move
the pins and re-run the MLS tests. Reads only public crates.io metadata.
"""
import json
import pathlib
import re
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFESTS = [ROOT / "spikes/e2ee/Cargo.toml", ROOT / "crates/client-store/Cargo.toml"]
PIN = re.compile(r'^(openmls[a-z_]*)\s*=\s*(?:\{[^}]*version\s*=\s*)?"=([0-9.]+)-(rc\.[0-9]+)"', re.M)


def stable_versions(crate):
    req = urllib.request.Request(
        f"https://crates.io/api/v1/crates/{crate}/versions?per_page=50",
        headers={"User-Agent": "velochat-ci-openmls-watch"},
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        data = json.load(r)
    return {v["num"] for v in data["versions"] if not v["yanked"] and "-" not in v["num"]}


def main():
    pins = {}
    for m in MANIFESTS:
        for crate, base, rc in PIN.findall(m.read_text()):
            pins[crate] = (base, rc)
    if not pins:
        print("no OpenMLS release-candidate pins left; this check can be removed")
        return 0
    ready = []
    for crate, (base, rc) in sorted(pins.items()):
        found = base in stable_versions(crate)
        print(f"{crate}: pinned {base}-{rc}, stable {base} {'RELEASED' if found else 'not yet'}")
        if found:
            ready.append(crate)
    if ready:
        print(f"::error::Stable OpenMLS releases are out for {', '.join(ready)}. "
              "Move the pins (docs/security/OPENMLS_UPGRADE.md) and re-run the MLS tests.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
