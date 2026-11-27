"""Draw the report figures from the archived result tables.

Run from the repository root:
    python report/figures/make_figures.py
Inputs are results/tables/{gate,diagnostic_pairs}.md. Outputs are PDFs next to this script.
"""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker
from matplotlib.colors import ListedColormap

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TABLES = ROOT / "results" / "tables"

# Palette shared with the TikZ pipeline figure (see main.tex). All text is black,
# so fills stay at the light end of the palette where black text stays legible.
ROSE, LILAC, SKY, STEEL, SLATE, NAVY, MIST = (
    "#e5c5c1", "#dcd9e6", "#becddc", "#90a8c5", "#556c8d", "#344c67", "#f0f4f8")
ROSE_EDGE = "#b98a84"


def use_libertine() -> None:
    """Typeset all figure text with pdflatex and the libertine package, the acmart body font."""
    plt.rcParams.update({
        "pgf.texsystem": "pdflatex", "pgf.rcfonts": False,
        "pgf.preamble": r"\usepackage[T1]{fontenc}\usepackage{libertine}",
        "font.family": "serif", "font.size": 7.5, "axes.labelsize": 7.5,
        "axes.titlesize": 7.5, "xtick.labelsize": 7, "ytick.labelsize": 7,
        "legend.fontsize": 7, "axes.edgecolor": SLATE, "axes.linewidth": 0.6,
        "text.color": "black", "axes.labelcolor": "black",
        "xtick.color": SLATE, "ytick.color": SLATE,
        "xtick.labelcolor": "black", "ytick.labelcolor": "black",
    })


def save(fig, name: str) -> None:
    fig.savefig(HERE / f"{name}.pdf", bbox_inches="tight", backend="pgf")
    plt.close(fig)


def read_md(name: str) -> list[dict[str, str]]:
    lines = [l for l in (TABLES / f"{name}.md").read_text(encoding="utf-8").splitlines() if l.startswith("|")]
    header = [c.strip() for c in lines[0].strip("|").split("|")]
    rows = []
    for line in lines[2:]:
        cells = [c.strip() for c in line.strip("|").split("|")]
        rows.append(dict(zip(header, cells)))
    return rows


def gate() -> None:
    rows = read_md("gate")
    keys = [("EC accepted: structural", "structural", STEEL),
            ("EC accepted: trusted contract", "trusted contract", SKY),
            ("EC accepted: semantic judgment", "semantic judgment", LILAC),
            ("Rejected: correct E suppression (cost)", "rejected, correct", ROSE),
            ("Rejected: wrong E suppression (benefit)", "rejected, wrong", ROSE_EDGE)]
    fig, ax = plt.subplots(figsize=(3.33, 1.45))
    for i, r in enumerate(rows):
        left = 0
        for key, _, color in keys:
            v = int(r[key])
            if v:
                ax.barh(i, v, left=left, color=color, edgecolor="white", linewidth=0.6, height=0.62)
                ax.text(left + v / 2, i, str(v), ha="center", va="center", fontsize=6.5, color="black")
                left += v
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([r["Run"] for r in rows])
    ax.invert_yaxis()
    ax.set_xlabel("Suppressions made by E")
    ax.xaxis.set_major_locator(matplotlib.ticker.MultipleLocator(5))
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    handles = [plt.Rectangle((0, 0), 1, 1, color=c, label=l) for _, l, c in keys[:4]]
    ax.legend(handles=handles, loc="upper center", ncol=2, frameon=False, bbox_to_anchor=(0.38, 1.42),
              handlelength=1.0, columnspacing=1.0)
    save(fig, "gate")


def pairs() -> None:
    rows = [r for r in read_md("diagnostic_pairs") if not r["Family"].startswith("**")]
    arms = ["S", "D", "L", "E", "EC"]
    solved = [[int(r[f"{a} pairs"].split("/")[0]) for a in arms] for r in rows]
    wrong = [[0, 0] + [int(w) for w in r["Wrongful (L/E/EC)"].split("/")] for r in rows]
    totals = [sum(col) for col in zip(*solved)]
    fig, ax = plt.subplots(figsize=(3.33, 2.55))
    ax.imshow(solved, cmap=ListedColormap([MIST, SKY, STEEL]), vmin=-0.5, vmax=2.5, aspect="auto")
    for i, row in enumerate(solved):
        for j, v in enumerate(row):
            ax.text(j, i, str(v), ha="center", va="center", fontsize=6.5, color="black")
            if wrong[i][j]:
                ax.scatter(j + 0.3, i - 0.22, s=14 * wrong[i][j], color=ROSE, edgecolor=ROSE_EDGE,
                           linewidth=0.6, zorder=3)
    ax.set_xticks(range(len(arms)))
    ax.set_xticklabels([f"{a}\n{t}/24" for a, t in zip(arms, totals)])
    ax.xaxis.tick_top()
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([r["Family"].replace("_", " ") for r in rows])
    ax.set_xticks([x + 0.5 for x in range(len(arms) - 1)], minor=True)
    ax.set_yticks([y + 0.5 for y in range(len(rows) - 1)], minor=True)
    ax.grid(which="minor", color="white", linewidth=1.0)
    ax.tick_params(which="both", length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    save(fig, "pairs")


if __name__ == "__main__":
    use_libertine()
    gate()
    pairs()
