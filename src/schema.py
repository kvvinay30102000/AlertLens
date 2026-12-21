"""
src/schema.py - the shape every triage answer must have.
pydantic checks Claude's JSON against this class and rejects anything else.
"""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

DISCLAIMER = "AI-assisted triage. Analyst review required."


class TriageResult(BaseModel):
    # Reject any key we did not define (catches typos like "severty")
    model_config = ConfigDict(extra="forbid")

    alert_id: str
    summary: str = Field(min_length=20)
    activity_type: str
    # Either a real-looking technique ID (T1110 or T1110.001) or N/A
    mitre_technique_id: str = Field(pattern=r"^(T\d{4}(\.\d{3})?|N/A)$")
    mitre_technique_name: str
    # Literal = only these exact values are allowed
    severity: Literal["Low", "Medium", "High", "Critical"]
    severity_reason: str
    verdict: Literal["true_positive", "false_positive", "needs_investigation"]
    next_steps: list[str] = Field(min_length=1, max_length=6)
    escalate_to_l2: bool
    confidence: Literal["Low", "Medium", "High"]
    # Added by our code, not by the model
    disclaimer: str = DISCLAIMER