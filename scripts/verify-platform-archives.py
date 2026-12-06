#!/usr/bin/env python3
"""Verify one platform leg's archives against their producer records and SBOMs.

Runs inside each build leg, in every mode, using the same checks the release
index applies (it imports them from build_release_index.py). It exists so that
a run which must not upload image archives, such as a paid dry run in a public
repository, still proves the archive hashes, config digests, platform and SBOM
image ids before anything is described.

Usage:
  verify-platform-archives.py --registry R --owner O --version V --arch A \\
      [--images DIR] [--evidence DIR] [--sboms DIR]

Exit status: 0 when all three images verify, 1 otherwise. Read-only.
"""

import argparse
import importlib.util
import sys
from pathlib import Path

SHORT = {
    "backend": "praxis-backend",
    "frontend": "praxis-frontend",
    "openbao": "praxis-openbao",
}


def _load_builder():
    path = Path(__file__).resolve().parent / "build_release_index.py"
    spec = importlib.util.spec_from_file_location("build_release_index", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--registry", required=True)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--arch", required=True, choices=("amd64", "arm64"))
    parser.add_argument("--sbom-spec-version", default="1.6")
    parser.add_argument("--images", type=Path, default=Path("images"))
    parser.add_argument("--evidence", type=Path, default=Path("scan-evidence"))
    parser.add_argument("--sboms", type=Path, default=Path("."))
    args = parser.parse_args()

    builder = _load_builder()
    seen = {}
    for short, package in SHORT.items():
        reference = f"{args.registry}/{args.owner}/{package}:{args.version}-{args.arch}"
        archive_sha, config_digest, daemon_ids = builder._verify_platform_archive(
            package,
            args.arch,
            reference,
            args.evidence / f"producer-{short}-{args.arch}-{args.version}.json",
            args.images / f"{short}-{args.arch}.tar",
        )
        builder._verify_image_sbom(
            args.sboms / f"sbom-{short}-{args.arch}-{args.version}.cdx.json",
            reference,
            args.sbom_spec_version,
            args.arch,
            config_digest,
            daemon_ids,
        )
        for label, value in (("archive", archive_sha), ("image config", config_digest)):
            if value in seen:
                print(
                    f"verify-platform-archives: {package} and {seen[value]} share "
                    f"one {label}",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            seen[value] = package
        print(f"verified {package} linux/{args.arch} {config_digest[:19]}")


if __name__ == "__main__":
    main()
