"""
src/report.py - sort triage results Critical first and save CSV + Markdown reports.
"""
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from src.schema import DISCLAIMER

ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT / "outputs"

# An ORDERED category: pandas sorts by this order, not alphabetically
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]
BADGE = {"Critical": "🔴 Critical", "High": "🟠 High", "Medium": "🟡 Medium", "Low": "🟢 Low"}


def build_dataframe(rows: list[dict]) -> pd.DataFrame:
    """Successful results only, worst first."""
    df = pd.DataFrame([r for r in rows if r.get("status") == "ok"])
    if df.empty:
        return df
    df["severity"] = pd.Categorical(df["severity"], categories=SEVERITY_ORDER, ordered=True)
    df["next_steps"] = df["next_steps"].apply(lambda steps: " | ".join(steps))
    return df.sort_values(["severity", "alert_id"]).reset_index(drop=True)


def save_reports(rows: list[dict], summary: dict) -> tuple[Path, Path]:
    OUTPUT_DIR.mkdir(exist_ok=True)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    df = build_dataframe(rows)
    failed = [r for r in rows if r.get("status") == "failed"]

    # ---- CSV: for Excel or for importing into a SIEM ----
    csv_path = OUTPUT_DIR / "triage_report.csv"
    csv_df = df.copy()
    csv_df["generated_at"] = generated
    csv_df.to_csv(csv_path, index=False)

    # ---- Markdown: for humans and GitHub ----
    md_path = OUTPUT_DIR / "triage_report.md"
    lines = [
        "# AlertLens triage report",
        "",
        f"> ⚠️ **{DISCLAIMER}**",
        "",
        f"- Generated: {generated}",
        f"- Model: `{summary['model']}`",
        f"- Alerts triaged: {summary['alerts_ok']} of {summary['alerts_total']}"
        f" ({summary['alerts_failed']} failed)",
        f"- Tokens: {summary['input_tokens']:,} in / {summary['output_tokens']:,} out"
        f" | estimated cost: ${summary['cost_usd']:.4f}",
        "",
    ]
    if not df.empty:
        counts = df["severity"].value_counts().reindex(SEVERITY_ORDER, fill_value=0)
        lines += ["## Severity overview", "",
                  " | ".join(f"{BADGE[s]}: **{counts[s]}**" for s in SEVERITY_ORDER), ""]

        table = df[["alert_id", "severity", "verdict", "mitre_technique_id",
                    "activity_type", "escalate_to_l2", "confidence"]].copy()
        table["severity"] = table["severity"].map(BADGE)
        table["escalate_to_l2"] = table["escalate_to_l2"].map({True: "⬆️ Yes", False: "No"})
        lines += ["## Queue (work top to bottom)", "", table.to_markdown(index=False), ""]

        lines += ["## Details", ""]
        for _, r in df.iterrows():
            lines += [
                f"### {r['alert_id']}: {BADGE[r['severity']]} · {r['activity_type']}",
                "",
                f"**Summary:** {r['summary']}",
                "",
                f"**Why this severity:** {r['severity_reason']}",
                "",
                f"**MITRE ATT&CK:** {r['mitre_technique_id']} {r['mitre_technique_name']}"
                f" · **Verdict:** {r['verdict']} · **Confidence:** {r['confidence']}",
                "",
                "**Next steps:**",
                *[f"1. {step}" for step in r["next_steps"].split(" | ")],
                "",
            ]
    if failed:
        lines += ["## Failed alerts", ""]
        lines += [f"- {r['alert_id']}: {r['error']}" for r in failed]
        lines += [""]

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return csv_path, md_path

    