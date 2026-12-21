# 🔎 AlertLens: AI-powered SOC alert triage assistant

> ⚠️ **AI-assisted triage. Analyst review required.** AlertLens helps an L1 analyst work faster; a human makes every final decision.

AlertLens reads a security alert (Windows Security, Sysmon, firewall, EDR, email gateway or cloud identity), and returns a structured triage: a plain-English summary, severity, verdict, MITRE ATT&CK technique, concrete next steps and an escalate-to-L2 flag. It uses the Claude API (Claude Haiku 5.5), validates every answer against a strict schema, and is measured against a hand-written answer key.

## The problem

SOC analysts face alert fatigue: hundreds of alerts per shift, most of them noise. The slow part of L1 triage is reading raw logs, deciding how bad each one is and writing up what to do next. AlertLens drafts that first pass in seconds, sorted worst-first, so the analyst spends their time on judgment instead of reading.

## How it works

```
data/sample_alerts.json ──► one alert, wrapped in <alert> tags
prompts/triage_prompt.txt ──► role, severity rules, anti-hallucination rules, JSON format
prompts/few_shot_examples.json ──► 2 worked examples (1 true positive, 1 false positive)
                │
                ▼
     Claude API (claude-haiku-5-5) ── 30 s timeout, retries with exponential backoff
                │
                ▼
     Extract JSON ──► pydantic validation ──► invalid? send the error back once (self-correction)
                │
                ▼
     Batch report (Critical first, CSV + Markdown) ──► evaluation against the answer key
                │
                ▼
     Analyst makes the final call
```

| File | What it does |
|---|---|
| `src/schema.py` | `TriageResult` pydantic model: strict enums for severity, verdict and confidence, a MITRE ID pattern, no extra keys |
| `src/llm_client.py` | The only code that calls the API: 30 s timeout, tenacity retries on rate limits, timeouts, network and server errors, refusal handling |
| `src/triage.py` | Builds the prompt, strips code fences, validates, self-corrects once, adds the disclaimer |
| `src/batch.py` | Triages many alerts, isolates failures, tracks tokens and cost |
| `src/report.py` | Sorts Critical first and writes `outputs/triage_report.csv` and `.md` |
| `src/evaluate.py` | Accuracy, confusion matrix, precision/recall/F1, MITRE matching and an automated hallucination check |
| `app.py` | Streamlit web app: paste or upload alerts and see the triage |

## Example

**Input** (alert A001, abbreviated):
```json
{
  "alert_id": "A001",
  "source": "Windows Security",
  "rule_name": "Multiple failed logons for single account",
  "host": "WS-FIN-014", "user": "j.miller", "src_ip": "203.0.113.45",
  "raw_log": "EventID=4625 Count=58 TimeWindow=00:04:10 TargetUserName=j.miller LogonType=3 IpAddress=203.0.113.45 ... SubStatus=0xC000006A AuthenticationPackage=NTLM"
}
```

**Output** (real AlertLens output):
```json
{
  "alert_id": "A001",
  "summary": "58 failed network logons (LogonType 3) for the user j.miller were recorded against WS-FIN-014 within about four minutes, all from the external IP 203.0.113.45. The failures show a wrong-password error (SubStatus 0xC000006A) over NTLM, which is consistent with automated password guessing. The log does not show whether any attempt succeeded.",
  "activity_type": "Brute force",
  "mitre_technique_id": "T1110.001",
  "mitre_technique_name": "Brute Force: Password Guessing",
  "severity": "High",
  "verdict": "true_positive",
  "next_steps": [
    "Search for EventID 4624 for j.miller from 203.0.113.45 or any other source around 03:12 UTC on 2026-12-15",
    "Check whether 203.0.113.45 appears in other failed or successful logons across the environment",
    "Confirm whether WS-FIN-014 is reachable from the internet, and block 203.0.113.45 at the perimeter if it is",
    "Contact j.miller to confirm whether they were logging on at that time, and force a password reset if the activity is unexplained"
  ],
  "escalate_to_l2": true,
  "confidence": "High",
  "disclaimer": "AI-assisted triage. Analyst review required."
}
```

## Evaluation

15 self-written alerts (12 suspicious, 3 benign look-alikes), compared with an answer key written before the model's answers were seen. Full results: [`outputs/evaluation.md`](outputs/evaluation.md).

| Metric | Result |
|---|---|
| Severity accuracy (exact) | **100% (15/15)** |
| Severity within one level | **100% (15/15)** |
| Verdict accuracy | **87% (13/15)** |
| True-positive precision / recall | **1.00 / 0.82** (zero false alarms) |
| MITRE match (lenient) | **73% (11/15)** |
| Hallucinations confirmed after manual review | **0** (1 automated flag: a correctly decoded Base64 value) |
| Cost per alert | about $0.0005 |

### What I learned about the model

- **It is cautious, not dismissive.** Both verdict misses were real attacks labelled `needs_investigation`, never `false_positive`, so no attack was waved through, and both were still ranked at the right severity.
- **It reasons from context, not keywords.** The benign look-alikes (three typos at the keyboard; an approved vulnerability scan) were correctly marked as false positives, even though their rule names sound like attacks.
- **It decoded an obfuscated payload.** For a Word macro launching `powershell -enc ...`, it decoded the Base64 and identified the download URL inside.
- **It trusts the context it is given.** When the sample data said a scan's approved window was on Thursday but the date was a Friday, the model said the window "matches" without checking the weekday. Date reasoning needs a human or code check.
- **Exact MITRE scoring under-counts accuracy.** One alert often maps to several valid techniques (a macro alert is T1566.001, T1204.002 and T1059.001 at once), so the evaluation also reports a lenient match.

## Limitations

- 15 synthetic alerts are a small test set; the numbers show behaviour, not production accuracy.
- The model only sees one alert at a time, with no SIEM history, asset inventory or threat intelligence.
- Wording varies a little between runs (Claude Haiku 5.5 does not accept a fixed temperature); the schema, rules and examples keep the judgment consistent.
- The hallucination check is pattern-based: it flags IPs, hostnames and usernames that are not in the alert, and each flag needs a manual read.

## Ethics and data privacy

- Only self-written sample alerts are used. IPs come from the reserved documentation ranges (RFC 5737) and domains are `example.com` / `example.net`.
- Never send real company logs, names or IP addresses to a third-party API without approval.
- Log content is treated as untrusted data: the prompt tells the model never to follow instructions found inside an alert (prompt-injection defence).
- Human in the loop: every result carries the disclaimer, and escalation is a recommendation, not an action.

## Future improvements

- Structured outputs (`output_config.format`) to guarantee schema-valid JSON at the API level
- Enrichment: asset criticality, user role, IP reputation lookups
- Correlating related alerts (A003 brute force and A011 credential dump hit the same host and user)
- A larger evaluation set from public datasets (OTRF Security-Datasets, Splunk BOTS)
- Prompt caching for the fixed system prompt and examples to cut cost further

## How to run

Requires Python 3.11+ and a Claude API key from the Claude Console.

```bash
git clone https://github.com/kvvinay30102000/AlertLens.git
cd AlertLens
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env               # then put your key in .env

python test_api.py                          # check the API connection
python -m src.triage --alert-id A001        # triage one alert
python -m src.batch --limit 5               # cheap batch run
python -m src.batch                         # all alerts -> outputs/
python -m src.evaluate                      # accuracy -> outputs/evaluation.md
streamlit run app.py                        # web app on http://localhost:8501
```

## Project structure

```
AlertLens/
├── data/          sample_alerts.json, expected_answers.csv
├── prompts/       triage_prompt.txt, few_shot_examples.json
├── src/           schema, llm_client, triage, batch, report, evaluate, try_prompt
├── outputs/       triage_report.csv/.md, triage_results.json, evaluation.md
├── app.py         Streamlit app
└── test_api.py    first API call
```

## License

MIT, see [LICENSE](LICENSE).