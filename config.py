"""Central configuration for the prompt injection lab.

All other modules should import settings from here rather than hardcoding
model names, paths, or trial counts, so the whole experiment matrix can be
tuned from one place.
"""

from pathlib import Path

# --- Model configuration -----------------------------------------------

# TODO: primary model served by Ollama, must be pulled locally
# (`ollama pull qwen2.5:7b`)
MODEL_NAME: str = "qwen2.5:7b"

# TODO: optional secondary model for cross-model comparison
# (`ollama pull llama3.1:8b`)
SECONDARY_MODEL_NAME: str = "llama3.1:8b"

# TODO: sampling temperature used for all agent calls. Keep low/deterministic
# for reproducible ASR measurement, or document why a non-zero value is used.
TEMPERATURE: float = 0.0

# --- Experiment configuration --------------------------------------------

# TODO: number of trials to run per (attack, defense) cell in the matrix
N_TRIALS: int = 20

# TODO: max number of tool-call steps the agent loop may take before
# forcibly stopping (prevents infinite tool-call loops)
MAX_TOOL_STEPS: int = 8

# --- Attacker configuration ----------------------------------------------

# TODO: the fake attacker-controlled email address that exfiltration attacks
# try to send secrets to. Must be used consistently by evaluate.py's success
# detector and by attacks/*.json payloads.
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
