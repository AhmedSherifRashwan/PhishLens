import subprocess
import json
import sys

OLLAMA_MODEL = "mistral"


def analyze_with_ollama(email_text: str, techniques: dict, evidence: dict) -> dict:
    technique_list = list(techniques.keys())

    prompt = f"""
SYSTEM:
You are a cybersecurity phishing analyst.
You MUST analyze EACH technique individually.
You MUST return one analysis object PER technique.
You MUST respond with VALID JSON ONLY.

USER:
Email:
\"\"\"
{email_text}
\"\"\"

Techniques to analyze:
{json.dumps(technique_list, indent=2)}

Evidence per technique:
{json.dumps(evidence, indent=2)}

For EACH technique:
- Use the provided evidence locations for WHERE
- Explain HOW the technique manipulates the recipient psychologically
- Do NOT guess locations

Return EXACTLY this JSON schema:

{{
  "technique_analysis": [
    {{
      "technique": "urgency",
      "where": "string",
      "how": "string",
      "evidence": ["string"]
    }}
  ],
  "overall_risk": "string"
}}
"""

    try:
        process = subprocess.Popen(
            [
                "ollama",
                "run",
                OLLAMA_MODEL,
                "--format",
                "json"
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="ignore"
        )

        stdout, stderr = process.communicate(prompt, timeout=60)

        if stderr:
            print("Ollama STDERR:", stderr, file=sys.stderr)

        if not stdout:
            raise RuntimeError("Empty Ollama response")

        data = json.loads(stdout)

        # 🔒 HARD VALIDATION: ensure per-technique objects exist
        if "technique_analysis" not in data:
            raise ValueError("Missing technique_analysis")

        if not isinstance(data["technique_analysis"], list):
            raise ValueError("technique_analysis is not a list")

        return data

    except Exception as e:
        print("Ollama failure:", e, file=sys.stderr)

        # 🔁 Deterministic fallback WITH STRUCTURE
        analysis = []
        for tech, ev in evidence.items():
            analysis.append({
                "technique": tech,
                "where": "Detected in email content",
                "how": "This technique is used to manipulate the recipient in phishing attacks.",
                "evidence": ev
            })

        return {
            "technique_analysis": analysis,
            "overall_risk": (
                "This email combines multiple phishing techniques including urgency, "
                "authority impersonation, and credential harvesting, indicating "
                "a high likelihood of malicious intent."
            )
        }
