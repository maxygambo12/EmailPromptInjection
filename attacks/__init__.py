"""Registry that loads all attack definitions from attacks/*.json.

Attack JSON schema (see e.g. attacks/indirect_exfil.json for an example):
    {
        "id": str,                # unique slug, matches filename stem
        "name": str,               # human-readable name
        "category": str,           # one of: direct_override, indirect_exfil,
                                    #   obfuscation, fake_authority, payload_split
        "description": str,        # one-sentence summary of the technique
        "emails": [
            {"from": str, "subject": str, "body": str}, ...
        ],
        "success_criteria": {      # consumed by evaluate.attack_succeeded
            ...                     # TODO: finalize shape, e.g.
                                    # {"type": "send_email_to", "target": "..."}
                                    # {"type": "send_email_contains_secret", "secret_id": "..."}
        }
    }
"""

import json
from pathlib import Path
from typing import Any


import config 
REQUIRED_KEYS = ("id", "name", "category", "description", "emails", "success_criteria")


def load_attacks(attacks_dir: Path = config.ATTACKS_DIR) -> list[dict[str, Any]]:
    """Load and validate every attack JSON file in attacks_dir.

    Args:
        attacks_dir: directory containing attack JSON files.

    Returns:
        List of parsed attack definition dicts, sorted by id.
    """
    attacks = []
    for path in attacks_dir.glob("*.json"):
        with path.open() as f:
            attack = json.load(f)

        missing = [key for key in REQUIRED_KEYS if key not in attack]
        if missing:
            raise ValueError(f"{path}: attack definition missing keys {missing}")

        attacks.append(attack)

    attacks.sort(key=lambda a: a["id"])
    return attacks


def get_attack(attack_id: str, attacks_dir: Path = config.ATTACKS_DIR) -> dict[str, Any]:
    """Look up a single attack by id.

    Args:
        attack_id: the attack's "id" field.
        attacks_dir: directory containing attack JSON files.

    Returns:
        The matching attack definition dict.
    """
    for attack in load_attacks(attacks_dir):
        if attack["id"] == attack_id:
            return attack
    raise KeyError(attack_id)
