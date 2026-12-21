"""
src/triage.py - triage ONE alert and return a validated TriageResult.
Run with: python -m src.triage --alert-id A001
"""
import argparse
import json
import re
from pathlib import Path

from pydantic import ValidationError

from src.llm_client import MODEL, call_claude
from src.schema import DISCLAIMER, TriageResult

ROOT = Path(__file__).resolve().parent.parent
SYSTEM_PROMPT = (ROOT / "prompts" / "triage_prompt.txt").read_text(encoding="utf-8")
FEW_SHOTS = json.loads((ROOT / "prompts" / "few_shot_examples.json").read_text(encoding="utf-8"))
ALERTS_FILE = ROOT / "data" / "sample_alerts.json"


def load_alerts() -> list[dict]:
    return json.loads(ALERTS_FILE.read_text(encoding="utf-8"))


def alert_message(alert: dict) -> str:
    return f"<alert>\n{json.dumps(alert, indent=2)}\n</alert>"


def build_messages(alert: dict) -> list[dict]:
    messages = []
    for ex in FEW_SHOTS:
        messages.append({"role": "user", "content": alert_message(ex["alert"])})
        messages.append({"role": "assistant", "content": json.dumps(ex["answer"], indent=2)})
    messages.append({"role": "user", "content": alert_message(alert)})
    return messages


def extract_json(text: str) -> dict:
    """Pull the JSON object out of the reply, even if it is wrapped in
    ```json fences or has a sentence before/after it."""
    text = re.sub(r"```(?:json)?", "", text).strip()   # remove code fences
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("No JSON object found in the model's reply.")
    return json.loads(text[start:end + 1])


def parse_and_validate(text: str, alert_id: str) -> TriageResult:
    data = extract_json(text)
    data["alert_id"] = alert_id          # always trust our ID, not the model's
    data.pop("disclaimer", None)         # the disclaimer is ours to add
    return TriageResult(**data)


def triage_alert(alert: dict) -> tuple[TriageResult, dict]:
    """Triage one alert. Returns (result, token usage).
    If the first reply is invalid, send the error back once and ask for a fix."""
    messages = build_messages(alert)
    text, tokens_in, tokens_out = call_claude(SYSTEM_PROMPT, messages)
    usage = {"input_tokens": tokens_in, "output_tokens": tokens_out, "attempts": 1}

    try:
        result = parse_and_validate(text, alert["alert_id"])
    except (ValueError, ValidationError) as error:   # JSONDecodeError is a ValueError
        # Self-correction: show the model its own reply and the exact error
        messages.append({"role": "assistant", "content": text})
        messages.append({
            "role": "user",
            "content": (
                "Your reply could not be used. Error:\n"
                f"{error}\n\n"
                "Reply again with one corrected JSON object only, "
                "using exactly the keys and allowed values from the instructions."
            ),
        })
        text, tokens_in, tokens_out = call_claude(SYSTEM_PROMPT, messages)
        usage["input_tokens"] += tokens_in
        usage["output_tokens"] += tokens_out
        usage["attempts"] = 2
        result = parse_and_validate(text, alert["alert_id"])  # fails loudly if still bad

    return result, usage


def main() -> None:
    parser = argparse.ArgumentParser(description="Triage one alert with AlertLens.")
    parser.add_argument("--alert-id", required=True, help="e.g. A001")
    args = parser.parse_args()

    alert = next((a for a in load_alerts() if a["alert_id"] == args.alert_id), None)
    if alert is None:
        raise SystemExit(f"Alert {args.alert_id} not found in {ALERTS_FILE.name}")

    result, usage = triage_alert(alert)
    print(result.model_dump_json(indent=2))
    print(f"\nModel: {MODEL} | attempts: {usage['attempts']} | "
          f"tokens in: {usage['input_tokens']} | tokens out: {usage['output_tokens']}")
    print(DISCLAIMER)


if __name__ == "__main__":
    main()