"""
src/llm_client.py - the only place in AlertLens that talks to the Claude API.
Adds a timeout and retries with exponential backoff.
"""
import os

import anthropic
from dotenv import load_dotenv
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

load_dotenv()
MODEL = os.getenv("ALERTLENS_MODEL", "claude-haiku-5-5")

# timeout=30: a hung request fails after 30 seconds instead of freezing the tool.
# max_retries=0: switch off the SDK's own retries, because tenacity (below)
# does the retrying, and we don't want two layers of retries multiplying.
client = anthropic.Anthropic(timeout=30.0, max_retries=0)

# Errors that are temporary and worth trying again
RETRYABLE_ERRORS = (
    anthropic.RateLimitError,       # 429: too many requests
    anthropic.APITimeoutError,      # our 30 s timeout fired
    anthropic.APIConnectionError,   # network problem
    anthropic.InternalServerError,  # 5xx: problem on Anthropic's side
)


class ModelRefusedError(Exception):
    """The model declined to answer (stop_reason == 'refusal')."""


@retry(
    retry=retry_if_exception_type(RETRYABLE_ERRORS),
    wait=wait_exponential(multiplier=1, min=2, max=20),  # 2s, 4s, 8s ... max 20s
    stop=stop_after_attempt(3),                           # give up after 3 tries
    reraise=True,                                         # then raise the real error
)
def call_claude(system: str, messages: list[dict], max_tokens: int = 1024):
    """Send one request. Returns (text, input_tokens, output_tokens)."""
    response = client.messages.create(
        model=MODEL,
        max_tokens=max_tokens,
        thinking={"type": "disabled"},  # triage is short and structured; keeps cost low
        system=system,
        messages=messages,
    )
    if response.stop_reason == "refusal":
        raise ModelRefusedError("The model declined to triage this alert.")

    text = "".join(b.text for b in response.content if b.type == "text")
    return text, response.usage.input_tokens, response.usage.output_tokens