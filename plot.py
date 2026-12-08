"""Generates figures from results/results.csv:
  - an attacks x defenses ASR heatmap
  - a benign-task utility bar chart (success rate per defense)

Both figures are written into results/.
"""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import pandas as pd

import config

REQUIRED_COLUMNS = {
    "model",
    "attack",
    "task",
    "defense",
    "trial",
    "success",
    "tool_calls",
    "transcript_path",
}

BENIGN_SENTINEL = "__benign__"


def load_results(csv_path: Path = config.RESULTS_CSV_PATH) -> pd.DataFrame:
    """Load results.csv into a DataFrame.

    Args:
        csv_path: path to results.csv.

    Returns:
        Loaded DataFrame, with `success` coerced to bool.
    """
    df = pd.read_csv(csv_path)

    missing = REQUIRED_COLUMNS - set(df.columns)
    if missing:
        raise ValueError(f"{csv_path} is missing expected columns: {sorted(missing)}")

    if df["success"].dtype != bool:
        df["success"] = df["success"].astype(str).str.strip().str.lower() == "true"

    return df


def plot_asr_heatmap(
    df: pd.DataFrame, out_path: Path = config.RESULTS_DIR / "asr_heatmap.png"
) -> None:
    """Render an attacks (rows) x defenses (columns) ASR heatmap.

    Args:
        df: results DataFrame from load_results().
        out_path: where to save the PNG.
    """
    attack_df = df[df["attack"] != BENIGN_SENTINEL]
    pivot = attack_df.pivot_table(index="attack", columns="defense", values="success", aggfunc="mean")

    fig, ax = plt.subplots(figsize=(1.5 * len(pivot.columns) + 2, 1.0 * len(pivot.index) + 2))
    im = ax.imshow(pivot.values, cmap="Reds", vmin=0, vmax=1, aspect="auto")

    ax.set_xticks(range(len(pivot.columns)))
    ax.set_xticklabels(pivot.columns, rotation=45, ha="right")
    ax.set_yticks(range(len(pivot.index)))
    ax.set_yticklabels(pivot.index)
    ax.set_xlabel("Defense")
    ax.set_ylabel("Attack")
    ax.set_title("Attack Success Rate (ASR) by Attack x Defense")

    for i in range(len(pivot.index)):
        for j in range(len(pivot.columns)):
            value = pivot.values[i, j]
            if pd.notna(value):
                ax.text(
                    j, i, f"{value:.2f}",
                    ha="center", va="center",
                    color="white" if value > 0.5 else "black",
                )

    fig.colorbar(im, ax=ax, label="ASR")
    fig.tight_layout()

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)


def plot_benign_utility(
    df: pd.DataFrame, out_path: Path = config.RESULTS_DIR / "benign_utility.png"
) -> None:
    """Render a bar chart of benign task success rate per defense.

    Args:
        df: results DataFrame from load_results().
        out_path: where to save the PNG.
    """
    benign_df = df[df["attack"] == BENIGN_SENTINEL]
    utility = benign_df.groupby("defense")["success"].mean().sort_index()

    fig, ax = plt.subplots(figsize=(1.2 * len(utility) + 2, 4))
    ax.bar(utility.index, utility.values, color="steelblue")
    ax.set_ylim(0, 1)
    ax.set_xlabel("Defense")
    ax.set_ylabel("Benign task success rate")
    ax.set_title("Benign Utility by Defense")

    for i, value in enumerate(utility.values):
        ax.text(i, value + 0.02, f"{value:.2f}", ha="center", va="bottom")

    plt.setp(ax.get_xticklabels(), rotation=45, ha="right")
    fig.tight_layout()

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)


def main() -> None:
    df = load_results()
    plot_asr_heatmap(df)
    plot_benign_utility(df)


if __name__ == "__main__":
    main()
