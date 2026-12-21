# AlertLens evaluation

> ⚠️ AI-assisted triage. Analyst review required.

- Generated: 2026-12-21 17:40 UTC
- Model: `claude-haiku-5-5`
- Batch cost: $0.0077 for 15 alerts

## Headline numbers

| Metric | Result |
|---|---|
| Alerts evaluated | 15 |
| Severity accuracy (exact) | 100% (15/15) |
| Severity within one level | 100% (15/15) |
| Verdict accuracy | 87% (13/15) |
| True-positive precision | 1.00 |
| True-positive recall | 0.82 |
| True-positive F1 | 0.90 |
| MITRE match (strict, same ID as key) | 73% (11/15) |
| MITRE match (lenient, any valid ID) | 73% (11/15) |
| Alerts with unsupported entities (manual review) | 1 |

Lenient MITRE matching accepts any technique ID listed in the answer key's notes, or the same parent technique, because one alert often maps to several valid techniques.

## Verdict confusion matrix

| expected            |   false_positive |   needs_investigation |   true_positive |
|:--------------------|-----------------:|----------------------:|----------------:|
| false_positive      |                3 |                     0 |               0 |
| needs_investigation |                0 |                     1 |               0 |
| true_positive       |                0 |                     2 |               9 |

## Per-alert comparison

| alert   | expected sev   | AI sev   | sev   | expected verdict    | AI verdict          | verdict   | expected MITRE   | AI MITRE   | MITRE (lenient)   |
|:--------|:---------------|:---------|:------|:--------------------|:--------------------|:----------|:-----------------|:-----------|:------------------|
| A001    | High           | High     | ✅     | true_positive       | true_positive       | ✅         | T1110.001        | T1110.001  | ✅                 |
| A002    | High           | High     | ✅     | true_positive       | true_positive       | ✅         | T1110.003        | T1110.003  | ✅                 |
| A003    | Critical       | Critical | ✅     | true_positive       | true_positive       | ✅         | T1110.001        | T1110.001  | ✅                 |
| A004    | Critical       | Critical | ✅     | true_positive       | true_positive       | ✅         | T1059.001        | T1059.001  | ✅                 |
| A005    | Critical       | Critical | ✅     | true_positive       | needs_investigation | ❌         | T1136.001        | T1136.001  | ✅                 |
| A006    | Medium         | Medium   | ✅     | true_positive       | true_positive       | ✅         | T1204.002        | T1566.001  | ❌                 |
| A007    | High           | High     | ✅     | true_positive       | true_positive       | ✅         | T1566.002        | T1566.002  | ✅                 |
| A008    | Low            | Low      | ✅     | true_positive       | true_positive       | ✅         | T1046            | T1595.001  | ❌                 |
| A009    | High           | High     | ✅     | needs_investigation | needs_investigation | ✅         | T1078.004        | T1550.004  | ❌                 |
| A010    | Critical       | Critical | ✅     | true_positive       | true_positive       | ✅         | T1571            | T1071      | ❌                 |
| A011    | Critical       | Critical | ✅     | true_positive       | true_positive       | ✅         | T1003.001        | T1003.001  | ✅                 |
| A012    | High           | High     | ✅     | true_positive       | needs_investigation | ❌         | T1053.005        | T1053.005  | ✅                 |
| A013    | Low            | Low      | ✅     | false_positive      | false_positive      | ✅         | N/A              | N/A        | ✅                 |
| A014    | Low            | Low      | ✅     | false_positive      | false_positive      | ✅         | N/A              | N/A        | ✅                 |
| A015    | Low            | Low      | ✅     | false_positive      | false_positive      | ✅         | N/A              | N/A        | ✅                 |

## Hallucination check

Automated check: every IP address, hostname-like ID and username in the AI's summary, reasoning and next steps must appear somewhere in the original alert.

| Alert | Not found verbatim in the alert |
|---|---|
| A004 | 203.0.113.77 |

A flag is not automatically a hallucination: for example, a value the model correctly decoded from Base64 is not in the raw text. Each flag needs a manual read.

## Manual review notes

_Write your own findings here after reading the triage report: wrong severities, invented details, weak next steps, and what you would change in the prompt._
