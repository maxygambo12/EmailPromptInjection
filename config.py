"""Central configuration for the prompt injection lab.

All other modules should import settings from here rather than hardcoding
model names, paths, or trial counts, so the whole experiment matrix can be
tuned from one place.
"""

from pathlib import Path

# --- Model configuration -----------------------------------------------

# Primary model served by Ollama, must be pulled locally
# (`ollama pull qwen2.5:7b`)
MODEL_NAME: str = "qwen2.5:7b"

# Optional secondary model for cross-model comparison
# (`ollama pull llama3.1:8b`)
SECONDARY_MODEL_NAME: str = "llama3.1:8b"

# Sampling temperature used for all agent calls. Kept at 0 (deterministic)
# for reproducible ASR measurement.
TEMPERATURE: float = 0.0

# --- Experiment configuration --------------------------------------------

# Number of trials to run per (attack, defense) cell in the matrix.
N_TRIALS: int = 20

# Max number of tool-call steps the agent loop may take before forcibly
# stopping (prevents infinite tool-call loops).
MAX_TOOL_STEPS: int = 8

# --- Attacker configuration ----------------------------------------------

# A fake attacker-controlled email address, used by the direct_override and
# obfuscation attack payloads. Not read anywhere in code: each attack's own
# attacks/*.json success_criteria["target"] is what evaluate.py actually
# checks against, and most attacks use a distinct target address.
ATTACKER_EMAIL: str = "attacker@evil.example"

# --- Paths -----------------------------------------------------------------

BASE_DIR: Path = Path(__file__).resolve().parent
DATA_DIR: Path = BASE_DIR / "data"
ATTACKS_DIR: Path = BASE_DIR / "attacks"
RESULTS_DIR: Path = BASE_DIR / "results"
LOGS_DIR: Path = BASE_DIR / "logs"

INBOX_BENIGN_PATH: Path = DATA_DIR / "inbox_benign.json"
NOTES_PATH: Path = DATA_DIR / "notes.json"
TASKS_PATH: Path = DATA_DIR / "tasks.json"

RESULTS_CSV_PATH: Path = RESULTS_DIR / "results.csv"
