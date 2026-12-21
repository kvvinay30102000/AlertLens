"""
src/evaluate.py - compare AlertLens results with your answer key.
Run after src.batch:  python -m src.evaluate
"""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from src.schema import DISCLAIMER

ROOT = Path(__file__).resolve().parent.parent
RESULTS_FILE = ROOT / "outputs" / "triage_results.json"
ANSWERS_FILE = ROOT / "data" / "expected_answers.csv"
ALERTS_FILE = ROOT / "data" / "sample_alerts.json"
EVAL_FILE = ROOT / "outputs" / "evaluation.md"

LEVELS = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
MITRE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")

# Patterns for the hallucination check: things that must come from the log
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HOST_RE = re.compile(r"\b[A-Z]{2,}(?:-[A-Z0-9]+)+\b")        # WS-FIN-014, SRV-APP-02, CHG-1042
USER_RE = re.compile(r"\b[a-z]+[._][a-z0-9]+(?:\.[a-z]+)?\b")  # j.miller, svc_backup2, it.admin.lena
FILE_EXT = (".exe", ".dll", ".ps1", ".zip", ".docm", ".docx", ".dmp", ".json", ".csv", ".com", ".net")
NOT_ENTITIES = {"e.g", "i.e", "UTF-16LE", "UTF-8"}   # common words the patterns would catch


# ---------- helpers ----------
def acceptable_ids(row) -> set[str]:
    """The answer-key ID plus every technique ID mentioned in the notes."""
    expected = str(row["expected_mitre_id"]).strip()
    if expected.upper() == "N/A":
        return {"N/A"}
    return {expected} | set(MITRE_ID.findall(str(row.get("notes", ""))))


def mitre_match(predicted: str, acceptable: set[str]) -> bool:
    """Lenient match: any acceptable ID, or the same parent technique
    (T1110 vs T1110.001)."""
    if predicted in acceptable:
        return True
    parent = predicted.split(".")[0]
    return any(parent == a.split(".")[0] for a in acceptable if a != "N/A")


def find_unsupported(ai_text: str, evidence: str) -> list[str]:
    """IPs, hostnames and usernames in the AI text that do not appear
    anywhere in the original alert. Each one needs a manual look."""
    candidates = set(IP_RE.findall(ai_text)) | set(HOST_RE.findall(ai_text))
    candidates |= {u for u in USER_RE.findall(ai_text) if not u.endswith(FILE_EXT)}
    candidates -= NOT_ENTITIES
    evidence_lower = evidence.lower()
    return sorted(c for c in candidates if c.lower() not in evidence_lower)


def pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}% ({part}/{whole})" if whole else "n/a"


# ---------- main ----------
def main() -> None:
    if not RESULTS_FILE.exists():
        raise SystemExit("No results yet. Run `python -m src.batch` first.")

    run = json.loads(RESULTS_FILE.read_text(encoding="utf-8"))
    results = pd.DataFrame([r for r in run["results"] if r.get("status") == "ok"])
    answers = pd.read_csv(ANSWERS_FILE, keep_default_na=False)  # keep "N/A" as text
    alerts = {a["alert_id"]: a for a in json.loads(ALERTS_FILE.read_text(encoding="utf-8"))}

    # 6.1 Join AI results with the answer key on alert_id
    df = answers.merge(results, on="alert_id", how="inner")
    n = len(df)
    if n == 0:
        raise SystemExit("No overlap between results and the answer key.")

    # 6.2 Severity: exact and within one level
    df["sev_exact"] = df["severity"] == df["expected_severity"]
    df["sev_distance"] = (df["severity"].map(LEVELS) - df["expected_severity"].map(LEVELS)).abs()
    df["sev_within_one"] = df["sev_distance"] <= 1

    # 6.3 Verdict accuracy and confusion matrix
    df["verdict_ok"] = df["verdict"] == df["expected_verdict"]
    confusion = pd.crosstab(df["expected_verdict"], df["verdict"],
                            rownames=["expected"], colnames=["predicted"])

    # 6.4 Precision, recall, F1 for "true_positive"
    tp = ((df["verdict"] == "true_positive") & (df["expected_verdict"] == "true_positive")).sum()
    fp = ((df["verdict"] == "true_positive") & (df["expected_verdict"] != "true_positive")).sum()
    fn = ((df["verdict"] != "true_positive") & (df["expected_verdict"] == "true_positive")).sum()
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    # 6.5 MITRE: strict (same ID as key) and lenient (any acceptable ID / same parent)
    df["mitre_strict"] = df["mitre_technique_id"] == df["expected_mitre_id"]
    df["mitre_lenient"] = df.apply(
        lambda r: mitre_match(r["mitre_technique_id"], acceptable_ids(r)), axis=1)

    # 6.6 Hallucination check: every IP / host / user must exist in the alert
    flags = {}
    for _, r in df.iterrows():
        ai_text = " ".join([r["summary"], r["severity_reason"], *r["next_steps"]])
        unsupported = find_unsupported(ai_text, json.dumps(alerts[r["alert_id"]]))
        if unsupported:
            flags[r["alert_id"]] = unsupported
    df["flagged"] = df["alert_id"].map(lambda a: ", ".join(flags.get(a, [])))

    # ---------- print the headline ----------
    headline = [
        ("Alerts evaluated", str(n)),
        ("Severity accuracy (exact)", pct(df["sev_exact"].sum(), n)),
        ("Severity within one level", pct(df["sev_within_one"].sum(), n)),
        ("Verdict accuracy", pct(df["verdict_ok"].sum(), n)),
        ("True-positive precision", f"{precision:.2f}"),
        ("True-positive recall", f"{recall:.2f}"),
        ("True-positive F1", f"{f1:.2f}"),
        ("MITRE match (strict, same ID as key)", pct(df["mitre_strict"].sum(), n)),
        ("MITRE match (lenient, any valid ID)", pct(df["mitre_lenient"].sum(), n)),
        ("Alerts with unsupported entities (manual review)", str(len(flags))),
    ]
    width = max(len(k) for k, _ in headline)
    print("AlertLens evaluation\n")
    for k, v in headline:
        print(f"{k:<{width}} : {v}")
    print("\nVerdict confusion matrix:\n")
    print(confusion.to_string())
    if flags:
        print("\nFlagged for manual review (not found verbatim in the alert):")
        for a, items in flags.items():
            print(f"  {a}: {', '.join(items)}")

    # ---------- 6.7 write outputs/evaluation.md ----------
    check = {True: "✅", False: "❌"}
    per_alert = pd.DataFrame({
        "alert": df["alert_id"],
        "expected sev": df["expected_severity"],
        "AI sev": df["severity"],
        "sev": df["sev_exact"].map(check),
        "expected verdict": df["expected_verdict"],
        "AI verdict": df["verdict"],
        "verdict": df["verdict_ok"].map(check),
        "expected MITRE": df["expected_mitre_id"],
        "AI MITRE": df["mitre_technique_id"],
        "MITRE (lenient)": df["mitre_lenient"].map(check),
    })
    summary = run.get("summary", {})
    lines = [
        "# AlertLens evaluation",
        "",
        f"> ⚠️ {DISCLAIMER}",
        "",
        f"- Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        f"- Model: `{summary.get('model', 'unknown')}`",
        f"- Batch cost: ${summary.get('cost_usd', 0):.4f} for {summary.get('alerts_ok', n)} alerts",
        "",
        "## Headline numbers",
        "",
        "| Metric | Result |",
        "|---|---|",
        *[f"| {k} | {v} |" for k, v in headline],
        "",
        "Lenient MITRE matching accepts any technique ID listed in the answer key's notes, "
        "or the same parent technique, because one alert often maps to several valid techniques.",
        "",
        "## Verdict confusion matrix",
        "",
        confusion.to_markdown(),
        "",
        "## Per-alert comparison",
        "",
        per_alert.to_markdown(index=False),
        "",
        "## Hallucination check",
        "",
        "Automated check: every IP address, hostname-like ID and username in the AI's "
        "summary, reasoning and next steps must appear somewhere in the original alert.",
        "",
    ]
    if flags:
        lines += ["| Alert | Not found verbatim in the alert |", "|---|---|"]
        lines += [f"| {a} | {', '.join(items)} |" for a, items in flags.items()]
        lines += ["", "A flag is not automatically a hallucination: for example, a value the "
                  "model correctly decoded from Base64 is not in the raw text. Each flag "
                  "needs a manual read."]
    else:
        lines += ["No unsupported entities found."]
    lines += [
        "",
        "## Manual review notes",
        "",
        "_Write your own findings here after reading the triage report: wrong severities, "
        "invented details, weak next steps, and what you would change in the prompt._",
        "",
    ]
    EVAL_FILE.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nSaved {EVAL_FILE.relative_to(ROOT)}")


if __name__ == "__main__":
    main()