"""
test_api.py - Phase 1 check: can we talk to the Claude API?
Run with: python test_api.py
"""
import os                       # lets us read environment variables
from dotenv import load_dotenv  # reads the .env file
import anthropic                # official Claude library

# 1. Load the variables from .env into this program's environment
load_dotenv()

# 2. Stop early with a clear message if the key is missing
if not os.getenv("ANTHROPIC_API_KEY"):
    raise SystemExit("ANTHROPIC_API_KEY not found. Check your .env file.")

# 3. Which model to use: from .env, or Haiku 5.5 as the default
MODEL = os.getenv("ALERTLENS_MODEL", "claude-haiku-5-5")

# 4. Create the client. It finds ANTHROPIC_API_KEY by itself.
client = anthropic.Anthropic()

# 5. A tiny, made-up test question (never real company data)
question = (
    "In two sentences, what does Windows Security Event ID 4625 mean "
    "and why should a SOC analyst care?"
)

try:
    # 6. Send the message
    response = client.messages.create(
        model=MODEL,
        max_tokens=300,                  # caps the reply length (and cost)
        thinking={"type": "disabled"},   # simple question: no thinking needed
        messages=[{"role": "user", "content": question}],
    )

    # 7. Check why the model stopped before reading the answer
    if response.stop_reason == "refusal":
        print("The model declined this request.")
    else:
        # The reply is a list of blocks; keep only the text ones
        answer = "".join(b.text for b in response.content if b.type == "text")
        print("Model:", MODEL)
        print("Answer:", answer)
        if response.stop_reason == "max_tokens":
            print("(Answer was cut off: raise max_tokens.)")

    # 8. Token usage, so you can watch costs
    print("Tokens in:", response.usage.input_tokens,
          "| Tokens out:", response.usage.output_tokens)

except anthropic.AuthenticationError:
    print("Your API key was rejected. Re-copy it into .env.")
except anthropic.NotFoundError:
    print(f"Model '{MODEL}' not found. Check ALERTLENS_MODEL in .env.")
except anthropic.RateLimitError:
    print("Rate limit hit. Wait a minute and try again.")
except anthropic.APIStatusError as e:
    print(f"API error {e.status_code}: {e.message}")
except anthropic.APIConnectionError:
    print("Could not reach the API. Check your internet connection.")