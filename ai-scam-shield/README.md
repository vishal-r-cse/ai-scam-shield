# 🛡️ AI Scam Shield

**AI Scam Shield** is a beginner-friendly Python & Streamlit cybersecurity web application that uses the **Google Gemini API** to analyze suspicious messages, emails, website URLs, and fake offers.

It gives you a **0–100 Risk Score**, a **Low / Medium / High / Critical** risk tier, plain-English explanations of red flags, and clear steps to stay safe.

> **Important Safety Rule:** AI Scam Shield checks text and URL patterns only. It does **not** visit live websites, check SSL ownership, or verify business identity—so it **never claims an unverified website is safe**.

---

## ✨ Features

- **4 Content Categories:** Analyze an **SMS / WhatsApp Message**, **Email**, **Website URL**, or **Fake Offer**.
- **Risk Score & Tier:** Clear `0–100` threat meter mapped to **Low**, **Medium**, **High**, or **Critical** risk.
- **Plain-English Red Flags:** Explains suspicious indicators without confusing security jargon.
- **Actionable Safety Advice:** Step-by-step recommendations tailored to the submitted content.
- **One-Click Sample Scams:** Built-in sidebar examples so you can test the dashboard right away.
- **Input Validation & Error Handling:** Friendly feedback for empty/invalid inputs, malformed URLs, missing API keys, or rate limits.
- **Streamlit Community Cloud Ready:** Supports both `GEMINI_API_KEY` environment variables and `st.secrets`.

---

## 📁 Project Structure

```text
ai-scam-shield/
├── .streamlit/
│   └── config.toml        # Cybersecurity dark theme
├── analyzer.py            # Input validation, Gemini API call, & safety guardrails
├── app.py                 # Streamlit dashboard UI
├── requirements.txt       # Python dependencies
├── .env.example           # Example environment variable file
├── .gitignore             # Excludes .env, secrets.toml, and venv files
└── README.md              # Setup & deployment guide
```

---

## 🚀 Run Locally

### 1. Clone or open the project folder

```bash
cd ai-scam-shield
```

### 2. Create and activate a virtual environment (recommended)

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Set your `GEMINI_API_KEY`

Get a free API key from [Google AI Studio](https://aistudio.google.com/apikey), then set it using **either** option:

- **Option A — `.env` file (easiest locally):**
  Copy `.env.example` to `.env` and replace the placeholder with your key:
  ```env
  GEMINI_API_KEY=your_actual_api_key
  ```
- **Option B — Environment variable:**
  - Windows PowerShell: `$env:GEMINI_API_KEY="your_actual_api_key"`
  - macOS / Linux: `export GEMINI_API_KEY="your_actual_api_key"`

### 5. Start the Streamlit app

```bash
streamlit run app.py
```

Open the local URL shown in your terminal (usually `http://localhost:8501`).

---

## ☁️ Deploy to Streamlit Community Cloud

1. Push this folder to a **GitHub repository** (`.gitignore` already protects `.env` and `.streamlit/secrets.toml`).
2. Go to [share.streamlit.io](https://share.streamlit.io) and click **Create app**.
3. Select your GitHub repository, branch, and set **Main file path** to `app.py`.
4. Open **Advanced settings → Secrets** and add:
   ```toml
   GEMINI_API_KEY = "your_actual_api_key"
   ```
5. Click **Deploy!**

---

## ⚠️ Disclaimer

AI Scam Shield is an educational and assistive screening tool. AI analysis can miss novel scams or flag legitimate messages. Always verify sensitive requests independently through official websites, apps, or trusted phone numbers.
