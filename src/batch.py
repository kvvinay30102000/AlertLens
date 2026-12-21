"""
src/batch.py - triage many alerts in one run and write the reports.
Run with:  python -m src.batch --limit 5    (cheap test run)
           python -m src.batch              (all alerts)
"""
import argparse
import json
import time
from pathlib import Path

from src.llm_client import MODEL
from src.report import save_reports
from src.triage import ALERTS_FILE, triage_alert

ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT / "outputs"
RESULTS_FILE = OUTPUT_DIR / "triage_results.json"   # raw results, used by Phase 6

# Claude Haiku 5.5 prices in US dollars per token (prompts up to 100K tokens).
# Check the current prices on Anthropic's pricing page if you change models.
PRICE_PER_INPUT_TOKEN = 0.10 / 1_000_000
PRICE_PER_OUTPUT_TOKEN = 0.50 / 1_000_000


def estimate_cost(input_tokens: int, output_tokens: int) -> float:
    return input_tokens * PRICE_PER_INPUT_TOKEN + output_tokens * PRICE_PER_OUTPUT_TOKEN


def run_batch(alerts: list[dict]) -> tuple[list[dict], dict]:
    """Triage each alert. One failure never stops the run."""
    rows = []
    total_in = total_out = 0
    failed = 0
    started = time.time()

    for i, alert in enumerate(alerts, start=1):
        alert_id = alert.get("alert_id", f"ROW{i}")
        prefix = f"[{i}/{len(alerts)}] {alert_id}"
        try:
            result, usage = triage_alert(alert)
            cost = estimate_cost(usage["input_tokens"], usage["output_tokens"])
            total_in += usage["input_tokens"]
            total_out += usage["output_tokens"]
            rows.append({
                **result.model_dump(),
                "status": "ok",
                "attempts": usage["attempts"],
                "input_tokens": usage["input_tokens"],
                "output_tokens": usage["output_tokens"],
                "cost_usd": round(cost, 6),
            })
            print(f"{prefix}: {result.severity:<8} {result.verdict:<20} "
                  f"{result.mitre_technique_id:<10} attempts={usage['attempts']} ${cost:.5f}")
        except Exception as error:   # isolate the failure, log it, keep going
            failed += 1
            rows.append({"alert_id": alert_id, "status": "failed",
                         "error": f"{type(error).__name__}: {error}"})
            print(f"{prefix}: FAILED ({type(error).__name__}: {error})")

    summary = {
        "model": MODEL,
        "alerts_total": len(alerts),
        "alerts_ok": len(alerts) - failed,
        "alerts_failed": failed,
        "input_tokens": total_in,
        "output_tokens": total_out,
        "cost_usd": round(estimate_cost(total_in, total_out), 6),
        "seconds": round(time.time() - started, 1),
    }
    return rows, summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Triage a batch of alerts with AlertLens.")
    parser.add_argument("--limit", type=int, default=15,
                        help="Maximum number of alerts to triage (default 15). Keeps test runs cheap.")
    parser.add_argument("--input", type=Path, default=ALERTS_FILE,
                        help="JSON file with a list of alerts (default data/sample_alerts.json)")
    args = parser.parse_args()

    alerts = json.loads(args.input.read_text(encoding="utf-8"))[: args.limit]
    print(f"Triaging {len(alerts)} alert(s) with {MODEL} ...\n")

    rows, summary = run_batch(alerts)

    OUTPUT_DIR.mkdir(exist_ok=True)
    RESULTS_FILE.write_text(json.dumps({"summary": summary, "results": rows}, indent=2),
                            encoding="utf-8")
    csv_path, md_path = save_reports(rows, summary)

    avg = summary["cost_usd"] / summary["alerts_ok"] if summary["alerts_ok"] else 0
    print(f"\nDone in {summary['seconds']} s: {summary['alerts_ok']} ok, "
          f"{summary['alerts_failed']} failed")
    print(f"Tokens: {summary['input_tokens']} in / {summary['output_tokens']} out | "
          f"estimated cost ${summary['cost_usd']:.4f} (about ${avg:.5f} per alert)")
    print(f"Reports: {csv_path.relative_to(ROOT)} and {md_path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()