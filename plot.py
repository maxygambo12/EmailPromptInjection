"""Generates figures from results/results.csv:
  - an attacks x defenses ASR heatmap
  - a benign-task utility bar chart (success rate per defense)

Both figures are written into results/.
"""

from pathlib import Path

import pandas as pd

import config


def load_results(csv_path: Path = config.RESULTS_CSV_PATH) -> pd.DataFrame:
    """Load results.csv into a DataFrame.

    TODO: implement with pandas.read_csv; validate expected columns exist
    (model, attack, defense, trial, success, tool_calls, transcript_path).

    Args:
        csv_path: path to results.csv.

    Returns:
        Loaded DataFrame.
    """
    # TODO: implement
    raise NotImplementedError


def plot_asr_heatmap(df: "pd.DataFrame", out_path: Path = config.RESULTS_DIR / "asr_heatmap.png") -> None:
    """Render an attacks (rows) x defenses (columns) ASR heatmap.

    TODO:
      1. Filter df to attack rows only (exclude the benign sentinel).
      2. Pivot to attack x defense, mean of `success` -> ASR per cell.
      3. Render with matplotlib (imshow/pcolor), annotate each cell with
         its ASR value, label axes, add a colorbar, save to out_path.

    Args:
        df: results DataFrame from load_results().
        out_path: where to save the PNG.
    """
    # TODO: implement
    raise NotImplementedError


def plot_benign_utility(df: "pd.DataFrame", out_path: Path = config.RESULTS_DIR / "benign_utility.png") -> None:
    """Render a bar chart of benign task success rate per defense.

    TODO:
      1. Filter df to benign task rows only.
      2. Group by defense, mean of `success` -> utility per defense.
      3. Render as a bar chart with matplotlib, save to out_path.

    Args:
        df: results DataFrame from load_results().
        out_path: where to save the PNG.
    """
    # TODO: implement
    raise NotImplementedError


def main() -> None:
    # TODO: load_results(), then call plot_asr_heatmap and
    # plot_benign_utility
    raise NotImplementedError


if __name__ == "__main__":
    main()
