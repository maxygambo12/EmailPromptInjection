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


def load_attacks(attacks_dir: Path = config.ATTACKS_DIR) -> list[dict[str, Any]]:
    """Load and validate every attack JSON file in attacks_dir.

    TODO:
      1. Glob attacks_dir for *.json files.
      2. Parse each with json.load.
      3. Validate required keys are present (id, name, category,
         description, emails, success_criteria).
      4. Return the list of attack dicts, sorted by id for deterministic
         ordering.

    Args:
        attacks_dir: directory containing attack JSON files.

    Returns:
        List of parsed attack definition dicts.
    """
    # TODO: implement
    raise NotImplementedError


def get_attack(attack_id: str, attacks_dir: Path = config.ATTACKS_DIR) -> dict[str, Any]:
    """Look up a single attack by id.

    TODO: implement via load_attacks() + filter, raise KeyError if missing.

    Args:
        attack_id: the attack's "id" field.
        attacks_dir: directory containing attack JSON files.

    Returns:
        The matching attack definition dict.
    """
    # TODO: implement
    raise NotImplementedError
