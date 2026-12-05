"""Application mapping contributor CLI.

Subcommands run without the database or the backend service:

  praxis-mappings list
      Print the mappings that ship with Praxis and their capabilities.

  praxis-mappings validate <mapping.json> [<mapping.json> ...]
      Check files against the mapping schema. Prints every error found.

  praxis-mappings qualify <mapping-id-or-file> --installed V --candidate V
      [--manager apt|rpm] [--installed-epoch N --candidate-epoch N]
      Show whether a candidate package version would be qualified for a package
      update under the mapping, and the reason when it is not. RPM needs both
      epochs; a Debian epoch is part of the version.

No subcommand reads the database, the environment's database settings or the
network, so they run anywhere the package is installed.

Exit codes: 0 success, 2 a mapping is invalid or a candidate is not qualified,
3 bad arguments or an unreadable file.

Invocation:

    docker compose exec backend python -m app.cli.mappings validate /tmp/app.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..services import application_mapping_service as svc

EXIT_OK = 0
EXIT_INVALID = 2
EXIT_BAD_ARGS = 3


def _cmd_list(_args: argparse.Namespace) -> int:
    for doc in svc.list_mappings():
        caps = ", ".join(
            f"{cap}={doc['capabilities'][cap]['status']}" for cap in svc.CAPABILITIES
        )
        print(f"{doc['id']}: {doc['product']} ({caps})")
    return EXIT_OK


def _cmd_validate(args: argparse.Namespace) -> int:
    status = EXIT_OK
    for name in args.files:
        path = Path(name)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"{name}: cannot read: {exc.strerror or exc}", file=sys.stderr)
            return EXIT_BAD_ARGS
        try:
            svc.parse_mapping_text(text)
        except svc.MappingError as exc:
            status = EXIT_INVALID
            print(f"{name}: INVALID")
            for error in exc.errors:
                print(f"  - {error}")
        else:
            print(f"{name}: OK")
    return status


def _load(target: str) -> Optional[Dict[str, Any]]:
    doc = svc.get_mapping(target)
    if doc is not None:
        return doc
    path = Path(target)
    if path.is_file():
        return svc.load_mapping_file(path)
    return None


def _cmd_qualify(args: argparse.Namespace) -> int:
    try:
        doc = _load(args.mapping)
    except svc.MappingError as exc:
        print("mapping is invalid:", "; ".join(exc.errors), file=sys.stderr)
        return EXIT_INVALID
    except OSError as exc:
        print(f"cannot read mapping: {exc.strerror or exc}", file=sys.stderr)
        return EXIT_BAD_ARGS
    if doc is None:
        print(f"no mapping named or at {args.mapping!r}", file=sys.stderr)
        return EXIT_BAD_ARGS
    verdict = svc.qualify_update(
        doc,
        args.manager,
        args.installed,
        args.candidate,
        installed_epoch=args.installed_epoch,
        candidate_epoch=args.candidate_epoch,
    )
    print(json.dumps(verdict, indent=2, sort_keys=True))
    return EXIT_OK if verdict["qualified"] else EXIT_INVALID


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="praxis-mappings", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="list shipped mappings").set_defaults(func=_cmd_list)
    val = sub.add_parser("validate", help="validate mapping files")
    val.add_argument("files", nargs="+")
    val.set_defaults(func=_cmd_validate)
    qual = sub.add_parser("qualify", help="evaluate a candidate version")
    qual.add_argument("mapping", help="a shipped mapping id or a mapping file")
    qual.add_argument("--installed", required=True, help="installed package version")
    qual.add_argument("--candidate", required=True, help="offered package version")
    qual.add_argument("--manager", choices=["apt", "rpm"], default="apt")
    qual.add_argument("--installed-epoch", type=int, default=None)
    qual.add_argument("--candidate-epoch", type=int, default=None)
    qual.set_defaults(func=_cmd_qualify)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        # ``--help`` exits successfully; every other parser exit is a usage error.
        return EXIT_OK if exc.code in (0, None) else EXIT_BAD_ARGS
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
