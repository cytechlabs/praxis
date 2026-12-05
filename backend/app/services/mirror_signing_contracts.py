"""Result type and containment check shared by the mirror signing engines.

``mirror_signing`` dispatches to its engine modules, and those modules need
these definitions. They live here so that no engine module imports the package
that dispatches to it. Signing runs on the standard library alone, so this
module must not import the database layer or any third-party package.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional


@dataclass(frozen=True)
class SigningResult:
    """Outcome of a single ``SigningEngine.sign_native`` call.

    ``signed_files`` is for logging only: the orchestrator records
    which artifacts landed so a forensic ``error_text="signing failed
    after writing X"`` is possible. Engine implementations append
    files in the order they're written so a partial-failure log
    reads naturally.
    """

    ok: bool
    signed_files: List[Path] = field(default_factory=list)
    error_text: Optional[str] = None


def containment_refusal(tree: Path, metadata: Iterable[Path]) -> Optional[str]:
    """Why signing ``metadata`` under ``tree`` is refused, or ``None``.

    Signing reads each of these files and writes its signatures into the same
    directory, so both must resolve inside the tree, whatever links the way
    there passes. Engines ask this about every file before reading any or
    writing anything. Signature files are only ever replaced, so a link already
    at one of their names is not followed.
    """
    for source in metadata:
        try:
            root = tree.resolve(strict=True)
            inside = all(
                path.resolve(strict=True).is_relative_to(root)
                for path in (source, source.parent)
            )
        except (OSError, RuntimeError):
            inside = False
        if not inside:
            return (
                f"{source.relative_to(tree)} is linked outside the tree "
                "or cannot be resolved"
            )
    return None
