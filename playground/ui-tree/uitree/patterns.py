"""Load a pattern family (data/<family>.yaml).

The resolver only reads `composer.roles` / `composer.structural`; the plain
names and descriptors are kept apart and used by the verify stage only.
"""

from dataclasses import dataclass
from pathlib import Path

import yaml

PATTERNS_DIR = Path(__file__).resolve().parent.parent / 'data'
DEFAULT_FAMILY = 'F5'


@dataclass
class Family:
    name: str                       # 'F5'
    path: Path
    raw: dict                       # the whole YAML
    roles: dict[str, dict]          # composer.roles, YAML order kept
    plain_names: dict[str, str]     # composer.plain_names (verification only)
    plain_descriptors: list[str]    # composer.plain_descriptors (verification only)


def load_family(name_or_path: str | Path = DEFAULT_FAMILY) -> Family:
    path = Path(name_or_path)
    if not path.suffix:
        path = PATTERNS_DIR / f'{name_or_path}.yaml'
    raw = yaml.safe_load(path.read_text(encoding='utf-8'))
    composer = raw.get('composer') or {}
    return Family(
        name=raw.get('family') or path.stem,
        path=path,
        raw=raw,
        roles=dict(composer.get('roles') or {}),
        plain_names=dict(composer.get('plain_names') or {}),
        plain_descriptors=list(composer.get('plain_descriptors') or []),
    )
