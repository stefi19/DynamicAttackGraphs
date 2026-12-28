"""Report medians by configuration. Pair individual epochs before taking ratios."""
import csv
import sys
from collections import defaultdict
from html import escape
from pathlib import Path
from statistics import median

groups = defaultdict(dict)
for source in sys.argv[2:]:
    with open(source, newline="") as stream:
        for row in csv.DictReader(stream):
            config = tuple(row[k] for k in ("topology", "size", "product", "every"))
            trial = tuple(row[k] for k in ("seed", "run_id", "epoch"))
            key = config + (row["engine"],)
            if trial in groups[key]:
                raise ValueError(f"duplicate trial {key} {trial}")
            groups[key][trial] = row

if not groups:
    raise SystemExit("usage: python3 scripts/plot_trials.py output.svg trials.csv ...")

def cost(row):
    return int(row["update_ns"]) + int(row["query_ns"] or 0)

bars = []
for key, data in sorted(groups.items()):
    label = " ".join(key)
    values = list(data.values())
    ns = median(map(cost, values))
    rss = [int(x["rss_bytes"]) for x in values if x["rss_bytes"]]
    print(label, "n", len(data), "median ns", ns, "median RSS bytes", median(rss) if rss else "missing")
    bars.append((label, ns / 1000))
    baseline = "Fresh" if key[2] == "membership" else "Rebuild"
    other = groups.get(key[:-1] + (baseline,))
    if other and key[-1] != baseline:
        if data.keys() != other.keys():
            raise ValueError("unmatched epochs")
        ratios = [cost(other[k]) / cost(v) for k, v in data.items()]
        print(f"  {baseline}/{key[-1]} median paired ratio {median(ratios):.3f}, "
              f"slower epochs {sum(r < 1 for r in ratios)}/{len(ratios)}")

height = 68 + 28 * len(bars)
scale = 430 / max(x for _, x in bars)
with Path(sys.argv[1]).open("w") as out:
    print(f'<svg xmlns="http://www.w3.org/2000/svg" width="960" height="{height}">', file=out)
    print('<rect width="100%" height="100%" fill="white"/><g font-family="monospace" fill="#16304a">', file=out)
    print('<text x="12" y="24">Median update + requested delivery (µs) · topology size product cadence engine</text>', file=out)
    for i, (label, us) in enumerate(bars):
        y = 55 + i * 28
        print(f'<text x="12" y="{y}">{escape(label)}</text>'
              f'<rect x="375" y="{y-13}" width="{us*scale}" height="15" fill="#177b7b"/>'
              f'<text x="{382+us*scale}" y="{y}">{us:.2f}</text>', file=out)
    print('</g></svg>', file=out)
