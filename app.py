"""
app.py - AlertLens web app (Phase 7).
Run with: streamlit run app.py   (stop with Ctrl+C)
"""
import io
import json

import pandas as pd
import streamlit as st

from src.llm_client import MODEL
from src.schema import DISCLAIMER
from src.triage import triage_alert

MAX_ALERTS_PER_RUN = 5          # protects your API budget
ALERT_FIELDS = ["alert_id", "timestamp", "source", "rule_name", "host", "user", "src_ip", "raw_log"]
BADGE = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}

st.set_page_config(page_title="AlertLens", page_icon="🔎", layout="wide")


# ---------- helpers ----------
def normalise(alert: dict, n: int) -> dict:
    """Make sure every alert has all 8 fields; missing ones become 'unknown'."""
    clean = {f: str(alert.get(f, "unknown")) for f in ALERT_FIELDS}
    if clean["alert_id"] == "unknown":
        clean["alert_id"] = f"WEB-{n:03d}"
    return clean


def parse_pasted(text: str) -> list[dict]:
    """JSON (one alert or a list) or, failing that, a raw log line."""
    try:
        data = json.loads(text)
        items = data if isinstance(data, list) else [data]
        return [normalise(a if isinstance(a, dict) else {"raw_log": json.dumps(a)}, i)
                for i, a in enumerate(items, 1)]
    except json.JSONDecodeError:
        return [normalise({"raw_log": text.strip()}, 1)]


def parse_upload(file) -> list[dict]:
    if file.name.lower().endswith(".csv"):
        df = pd.read_csv(file).fillna("unknown")
        return [normalise(row, i) for i, row in enumerate(df.to_dict("records"), 1)]
    data = json.load(file)
    items = data if isinstance(data, list) else [data]
    return [normalise(a, i) for i, a in enumerate(items, 1)]


def mitre_link(technique_id: str) -> str:
    if technique_id == "N/A":
        return "N/A"
    url = "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"
    return f"[{technique_id}]({url})"


def run_triage(alerts: list[dict]) -> None:
    if len(alerts) > MAX_ALERTS_PER_RUN:
        st.info(f"Only the first {MAX_ALERTS_PER_RUN} alerts are triaged per run to protect your budget.")
        alerts = alerts[:MAX_ALERTS_PER_RUN]
    results = []
    progress = st.progress(0.0, text="Triaging ...")
    for i, alert in enumerate(alerts, 1):
        try:
            result, usage = triage_alert(alert)
            results.append({**result.model_dump(), "tokens": usage["input_tokens"] + usage["output_tokens"]})
        except Exception as error:
            results.append({"alert_id": alert["alert_id"], "error": f"{type(error).__name__}: {error}"})
        progress.progress(i / len(alerts), text=f"Triaged {i} of {len(alerts)}")
    progress.empty()
    st.session_state["results"] = results


def show_result(r: dict) -> None:
    if "error" in r:
        st.error(f"**{r['alert_id']}** could not be triaged: {r['error']}")
        return
    with st.container(border=True):
        left, right = st.columns([3, 1])
        left.subheader(f"{BADGE[r['severity']]} {r['severity']} · {r['activity_type']}")
        left.caption(f"Alert {r['alert_id']} · verdict: {r['verdict']} · confidence: {r['confidence']}")
        if r["escalate_to_l2"]:
            right.error("⬆️ Escalate to L2")
        else:
            right.success("Handle at L1")
        st.write(r["summary"])
        st.markdown(f"**Why this severity:** {r['severity_reason']}")
        st.markdown(f"**MITRE ATT&CK:** {mitre_link(r['mitre_technique_id'])} {r['mitre_technique_name']}")
        st.markdown("**Next steps:**\n" + "\n".join(f"1. {s}" for s in r["next_steps"]))


# ---------- layout ----------
st.title("🔎 AlertLens")
st.caption("AI-powered SOC alert triage assistant")
st.warning(f"**{DISCLAIMER}** AlertLens assists the analyst; it does not make the final decision.")

with st.sidebar:
    st.header("Settings")
    st.markdown(f"**Model:** `{MODEL}`")
    st.markdown(f"**Max alerts per run:** {MAX_ALERTS_PER_RUN}")
    st.error("🔒 **Privacy:** only paste sample or public data. Never paste real company logs, "
             "real names or real IP addresses: everything you submit is sent to the Claude API.")

paste_tab, upload_tab = st.tabs(["Paste an alert", "Upload a file"])

with paste_tab:
    example = json.dumps({
        "alert_id": "DEMO-1", "timestamp": "2026-12-20T02:10:00Z", "source": "Windows Security",
        "rule_name": "Multiple failed logons for single account", "host": "WS-DEMO-01",
        "user": "demo.user", "src_ip": "203.0.113.10",
        "raw_log": "EventID=4625 Count=40 TimeWindow=00:03:00 TargetUserName=demo.user "
                   "LogonType=10 IpAddress=203.0.113.10 SubStatus=0xC000006A",
    }, indent=2)
    pasted = st.text_area("Alert as JSON, or a raw log line", value=example, height=260)
    if st.button("Triage", type="primary", key="paste_btn") and pasted.strip():
        run_triage(parse_pasted(pasted))

with upload_tab:
    upload = st.file_uploader("A .json file (one alert or a list) or a .csv with the alert columns",
                              type=["json", "csv"])
    if upload is not None and st.button("Triage file", type="primary", key="upload_btn"):
        try:
            run_triage(parse_upload(upload))
        except (ValueError, json.JSONDecodeError) as error:
            st.error(f"Could not read the file: {error}")

results = st.session_state.get("results", [])
if results:
    st.divider()
    st.header("Results")
    for r in results:
        show_result(r)

    ok = [r for r in results if "error" not in r]
    if ok:
        df = pd.DataFrame(ok)
        df["next_steps"] = df["next_steps"].apply(" | ".join)
        buffer = io.StringIO()
        df.to_csv(buffer, index=False)
        st.download_button("⬇️ Download results as CSV", buffer.getvalue(),
                           file_name="alertlens_results.csv", mime="text/csv")