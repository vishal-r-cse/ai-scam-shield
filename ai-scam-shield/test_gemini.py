
import os
from google import genai

key = os.getenv("GEMINI_API_KEY")

if not key:
    print("API key missing")
    raise SystemExit

client = genai.Client(api_key=key)

try:
    print("Testing Gemini connection...")

    response = client.models.generate_content(
        model="gemini-3.5-flash",
        contents="Reply with: Gemini connection successful",
    )

    print("SUCCESS:", response.text)

except Exception as e:
    print("Gemini error:", type(e).__name__, str(e))
