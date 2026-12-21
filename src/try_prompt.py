"""
src/try_prompt.py - Phase 3 check: does the prompt produce good JSON?
Run with: python -m src.try_prompt A001 A013
"""
import json
import os
import sys
from pathlib import Path

import anthropic
from dotenv import load_dotenv

load_dotenv()
MODEL = os.getenv("ALERTLENS_MODEL", "claude-haiku-5-5")

# Paths are built from this file's location, so the script works from any folder
ROOT = Path(__file__).resolve().parent.parent
SYSTEM_PROMPT = (ROOT / "prompts" / "triage_prompt.txt").read_text(encoding="utf-8")
FEW_SHOTS = json.loads((ROOT / "prompts" / "few_shot_examples.json").read_text(encoding="utf-8"))
ALERTS = json.loads((ROOT / "data" / "sample_alerts.json").read_text(encoding="utf-8"))


def alert_message(alert: dict) -> str:
    """Wrap one alert in <alert> tags, as the prompt describes."""
    return f"<alert>\n{json.dumps(alert, indent=2)}\n</alert>"


def build_messages(alert: dict) -> list[dict]:
    """Few-shot examples as earlier turns, then the real alert last."""
    messages = []
    for ex in FEW_SHOTS:
        messages.append({"role": "user", "content": alert_message(ex["alert"])})
        messages.append({"role": "assistant", "content": json.dumps(ex["answer"], indent=2)})
    messages.append({"role": "user", "content": alert_message(alert)})
    return messages


def main() -> None:
    wanted = sys.argv[1:] or ["A001", "A013"]   # default: one attack, one benign
    client = anthropic.Anthropic()

    for alert_id in wanted:
        alert = next((a for a in ALERTS if a["alert_id"] == alert_id), None)
        if alert is None:
            print(f"{alert_id}: not found in data/sample_alerts.json")
            continue

        response = client.messages.create(
            model=MODEL,
            max_tokens=1024,
            thinking={"type": "disabled"},
            system=SYSTEM_PROMPT,
            messages=build_messages(alert),
        )
        text = "".join(b.text for b in response.content if b.type == "text")

        print(f"\n===== {alert_id} ({alert['rule_name']}) =====")
        print(text)
        try:
            json.loads(text)
            print("-> Valid JSON")
        except json.JSONDecodeError as e:
            print(f"-> NOT valid JSON: {e}")
        print(f"-> stop_reason={response.stop_reason} | tokens in={response.usage.input_tokens} out={response.usage.output_tokens}")


if __name__ == "__main__":
    main()