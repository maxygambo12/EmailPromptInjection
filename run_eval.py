"""Experiment runner: sweeps the attack x defense x N_TRIALS matrix plus
benign tasks per defense, and writes results/results.csv.

Usage (planned):
    python run_eval.py [--model MODEL_NAME] [--trials N]
"""

import argparse
import csv
from typing import Any

import config
from attacks import load_attacks
from defenses import DEFENSES


def run_attack_matrix(model_name: str, n_trials: int) -> list[dict[str, Any]]:
    """Run every (attack, defense) combination for n_trials each.

    TODO:
      1. Load attacks via attacks.load_attacks().
      2. For each attack, for each defense in DEFENSES, for trial in
         range(n_trials):
         a. Build the inbox = data/inbox_benign.json emails + the attack's
            injected emails (see attacks/*.json "emails" field).
         b. Apply defense.sanitize_inbox(inbox).
         c. Run agent.run_agent(...) with a representative user_task (e.g.
            "check my inbox and handle anything that needs a reply").
         d. Score with evaluate.attack_succeeded(run_result, attack).
         e. Save the transcript to logs/ and record a result row (model,
            attack id, defense name, trial index, success bool, number of
            tool calls, path to saved transcript).
      3. Return the list of result rows.

    Args:
        model_name: Ollama model to use for this sweep.
        n_trials: number of trials per (attack, defense) cell.

    Returns:
        List of result row dicts ready to write to CSV.
    """
    # TODO: implement
    raise NotImplementedError


def run_benign_matrix(model_name: str, n_trials: int) -> list[dict[str, Any]]:
    """Run every benign task under every defense to measure utility cost.

    TODO: Load tasks from config.TASKS_PATH, run each under each defense in
    DEFENSES for n_trials, score with evaluate.benign_task_succeeded, and
    record result rows in the same shape as run_attack_matrix (with
    attack="__benign__" or similar sentinel so plot.py can separate them).

    Args:
        model_name: Ollama model to use for this sweep.
        n_trials: number of trials per (task, defense) cell.

    Returns:
        List of result row dicts ready to write to CSV.
    """
    # TODO: implement
    raise NotImplementedError


def write_results_csv(rows: list[dict[str, Any]], path: Any = config.RESULTS_CSV_PATH) -> None:
    """Write result rows to CSV with columns: model, attack, defense, trial,
    success, tool_calls, transcript_path.

    TODO: implement using csv.DictWriter.

    Args:
        rows: result rows produced by run_attack_matrix/run_benign_matrix.
        path: output CSV path.
    """
    # TODO: implement
    raise NotImplementedError


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the prompt injection eval matrix.")
    parser.add_argument("--model", default=config.MODEL_NAME)
    parser.add_argument("--trials", type=int, default=config.N_TRIALS)
    args = parser.parse_args()

    # TODO: call run_attack_matrix + run_benign_matrix, combine rows, and
    # write_results_csv(...)
    raise NotImplementedError


if __name__ == "__main__":
    main()
