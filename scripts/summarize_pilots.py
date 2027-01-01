"""Check the archived pilot matrix, then regenerate the numerical appendix."""
import csv
import math
from collections import defaultdict
from pathlib import Path
from statistics import mean, median
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "research" / "results"
MATRIX = {
    "m5": ("Explicit Rebuild Live Fresh", 320),
    "m6": ("Explicit Rebuild Factorised Indexed", 160),
    "m7": ("Explicit Factorised Indexed Selective", 480),
    "m8": ("Live Fresh Worklist", 240),
    "stream": ("Explicit Factorised Indexed Selective", 1600),
}
KEY = ("topology", "size", "seed", "every", "run_id", "epoch")
COUNTS = ("events", "net_events", "m", "j", "m_added", "m_removed",
          "j_added", "j_removed", "changed_access", "changed_exec",
          "changed_own", "changed_goal", "affected_hosts")


def load(name, engines, count):
    with (OUT / f"{name}.csv").open(newline="") as src:
        rows = list(csv.DictReader(src))
    if len(rows) != count:
        raise ValueError(f"{name} has {len(rows)} rows, expected {count}")
    grouped = defaultdict(dict)
    for row in rows:
        key = tuple(row[k] for k in KEY)
        mode = row["engine"]
        if mode in grouped[key]:
            raise ValueError(f"duplicate {name} {mode} {key}")
        grouped[key][mode] = row
        if bool(row["query_ns"]) != (int(row["epoch"]) % int(row["every"]) == 0):
            raise ValueError(f"incorrect query cadence {name} {key}")
        if sum(int(row[k]) for k in COUNTS[8:12]) != int(row["m_added"]) + int(row["m_removed"]):
            raise ValueError(f"inconsistent truth delta {name} {key}")
    for key, modes in grouped.items():
        if set(modes) != set(engines.split()):
            raise ValueError(f"mismatched engines {name} {key}")
        if len({tuple(row[k] for k in COUNTS) for row in modes.values()}) != 1:
            raise ValueError(f"mismatched replay counts {name} {key}")
    return rows


def cost(row):
    return int(row["update_ns"]) + int(row["query_ns"] or 0)


def summary(name, rows):
    groups = defaultdict(list)
    for row in rows:
        label = f"{row['topology']} {row['size']}"
        if name == "m8" and row["topology"] == "chain":
            label += " cut" if int(row["epoch"]) % 2 else " restore"
        groups[label, row["product"], row["every"], row["engine"]].append(row)
    lines = [f"## [{name}]({name}.csv)", "", f"![{name} medians]({name}.svg)", "",
             "| Trace | Product | Every | Mode | N | Update | Query | Combined | Mean | P95 | RSS MB |",
             "|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|"]
    for key, data in sorted(groups.items()):
        costs = sorted(map(cost, data))
        updates = [int(x["update_ns"]) for x in data]
        queries = [int(x["query_ns"]) for x in data if x["query_ns"]]
        rss = [int(x["rss_bytes"]) for x in data if x["rss_bytes"]]
        p95 = costs[math.ceil(0.95 * len(costs)) - 1]
        q = f"{median(queries)/1000:.3f}" if queries else "—"
        mem = f"{median(rss)/1e6:.2f}" if rss else "—"
        lines.append("| " + " | ".join(key) + f" | {len(data)} | {median(updates)/1000:.3f} "
                     f"| {q} | {median(costs)/1000:.3f} | {mean(costs)/1000:.3f} "
                     f"| {p95/1000:.3f} | {mem} |")
    return lines + [""]


def stream_summary(rows):
    runs = defaultdict(list)
    stable = changed = 0
    for row in rows:
        runs[row["engine"], row["seed"]].append(cost(row))
        if row["engine"] == "Explicit" and row["m_added"] == row["m_removed"] == "0":
            stable += 1
            changed += int(int(row["j_added"]) + int(row["j_removed"]) > 0)
    lines = [f"Of {stable} batches with unchanged membership, {changed} changed the application graph.",
             "", "### Median combined latency by seed in µs", "",
             "| Mode | 101 | 102 | 103 | 104 |", "|---|---:|---:|---:|---:|"]
    for mode in MATRIX["stream"][0].split():
        values = [median(runs[mode, str(seed)]) / 1000 for seed in range(101, 105)]
        lines.append(f"| {mode} | " + " | ".join(f"{x:.3f}" for x in values) + " |")
    return lines


def main():
    report = ["# Pilot measurements", "",
              "Regenerate with `python3 scripts/summarize_pilots.py`. See the [protocol](../../BENCHMARKS.md) and [revision log](../../RESEARCH_PROGRESS.md).",
              "", "Times are in µs. Update, query, combined and RSS are medians. Query includes only requested deliveries. Combined sums update and requested delivery per epoch before aggregation. Mean and nearest-rank P95 also use combined cost. RSS is in decimal MB. The M8 table splits the two chain operations that the plot pools. Compare like products within one pilot.", ""]
    studies = {k: load(k, *params) for k, params in MATRIX.items()}
    for name, rows in studies.items():
        subprocess.run([sys.executable, str(ROOT / "scripts/plot_trials.py"),
                        str(OUT / f"{name}.svg"), str(OUT / f"{name}.csv")], check=True)
        report.extend(summary(name, rows))
    report.extend(stream_summary(studies["stream"]))
    (OUT / "README.md").write_text("\n".join(report) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
