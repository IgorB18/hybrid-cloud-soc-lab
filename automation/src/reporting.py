from collections import Counter
import html
import json


def render(counts, findings, demo=False):
    title = "Synthetic SOC triage example" if demo else "Private SOC triage report"
    levels = Counter(f["Priority"] for f in findings)
    lines = [f"# {title}", "", f"Windows rows: {counts['Windows']:,} | AWS rows: {counts['AWS']:,}",
             "", f"**{len(findings)} review items** · High {levels['High']} · "
             f"Medium {levels['Medium']} · Low {levels['Low']}", "",
             "Scores guide review. They do not confirm compromise. All times are UTC. "
             "False means no matching record was seen in the supplied data.", ""]
    for n, f in enumerate(findings, 1):
        lines.extend([f"## {n}. {f['Kind']} · {f['Priority']} ({f['Score']}/100)",
                      "", f"{f['Time']}  ", f["Review"], "", "<pre>"])
        for key, value in f.items():
            if key not in {"Kind", "Time", "Review", "Score", "Priority"}:
                lines.append(f"{key}: {html.escape(str(value))}")
        lines.extend(["</pre>", ""])
    return "\n".join(lines)


def save(folder, counts, findings, demo=False):
    folder.mkdir(exist_ok=True)
    if not demo:
        payload = {"counts": counts, "findings": findings}
        (folder / "triage.json").write_text(json.dumps(payload, indent=2), encoding="utf8")
    path = folder / ("sample_report.md" if demo else "triage.md")
    path.write_text(render(counts, findings, demo), encoding="utf8")
    return path
