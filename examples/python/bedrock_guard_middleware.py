"""Minimal Python middleware guarding prompts before Amazon Bedrock / LLM calls."""
import os
import json
import urllib.request

GUARD_URL = os.getenv("CORENOVA_GUARD_URL", "https://guard.corenovacloud.com/v1/guard")
API_KEY = os.getenv("CORENOVA_API_KEY", "")


def guard_prompt(text: str) -> dict:
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "CoreNova-AI-Guard-Starter/1.0",
    }
    if API_KEY:
        headers["Authorization"] = f"Bearer {API_KEY}"
    req = urllib.request.Request(
        GUARD_URL,
        data=json.dumps({"text": text}).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


if __name__ == "__main__":
    sample = "Summarize invoice for alice@corp.io using AWS key AKIAIOSFODNN7EXAMPLE"
    print(json.dumps(guard_prompt(sample), indent=2))
