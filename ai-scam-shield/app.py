"""AI Scam Shield — Beginner-friendly cybersecurity dashboard powered by Streamlit & Gemini."""

from __future__ import annotations

import html
import os
from datetime import datetime

import streamlit as st

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from analyzer import (
    CONTENT_TYPES,
    MAX_INPUT_LENGTH,
    AnalyzerConfigError,
    AnalyzerRuntimeError,
    ScamAnalysisResult,
    analyze_content,
    contains_url,
    validate_input,
)

st.set_page_config(
    page_title="AI Scam Shield",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

RISK_STYLES = {
    "Low": {
        "color": "#22c55e",
        "bg": "rgba(34, 197, 94, 0.12)",
        "border": "rgba(34, 197, 94, 0.35)",
        "badge": "LOW RISK",
    },
    "Medium": {
        "color": "#f59e0b",
        "bg": "rgba(245, 158, 11, 0.12)",
        "border": "rgba(245, 158, 11, 0.35)",
        "badge": "MEDIUM RISK",
    },
    "High": {
        "color": "#f97316",
        "bg": "rgba(249, 115, 22, 0.14)",
        "border": "rgba(249, 115, 22, 0.40)",
        "badge": "HIGH RISK",
    },
    "Critical": {
        "color": "#ef4444",
        "bg": "rgba(239, 68, 68, 0.15)",
        "border": "rgba(239, 68, 68, 0.45)",
        "badge": "CRITICAL RISK",
    },
}

SEVERITY_COLORS = {
    "Low": "#38bdf8",
    "Medium": "#f59e0b",
    "High": "#ef4444",
}

INPUT_PLACEHOLDERS = {
    "SMS / WhatsApp Message": (
        "Example: URGENT: Your bank account is suspended. "
        "Verify within 2 hours at http://secure-bank-login-help.com or lose access."
    ),
    "Email": (
        "Example: From: support@paypa1-billing.com\n"
        "Subject: Unusual sign-in detected\n"
        "Click here immediately to confirm your password and billing card."
    ),
    "Website URL": "https://example-login-check.com",
    "Fake Offer": (
        "Example: Congratulations! You won a brand new iPhone 16 Pro. "
        "Pay only $2.99 shipping via gift card in the next 10 minutes to claim!"
    ),
}

SAMPLE_INPUTS = {
    "SMS / WhatsApp Message": (
        "ALERT: Your parcel delivery failed due to an incomplete address. "
        "Update your details and pay a $1.99 redelivery fee now at https://usps-track-reschedule.top/pay"
    ),
    "Email": (
        "From: billing-notice@micros0ft-support.info\n"
        "Subject: Immediate Action Required: Office Subscription Cancelled\n\n"
        "Dear Customer, your payment failed. Your files will be deleted in 24 hours unless you "
        "re-enter your account password and card number at http://ms-account-restore.xyz."
    ),
    "Website URL": "http://paypa1-account-verify-center.com/login",
    "Fake Offer": (
        "Work from home 1 hour a day and earn $950 guaranteed! No experience needed. "
        "Send a $45 registration deposit in crypto to unlock your starter kit today."
    ),
}


def get_gemini_api_key() -> str:
    """Read GEMINI_API_KEY from environment variables or Streamlit Secrets."""
    env_key = os.getenv("GEMINI_API_KEY", "").strip()
    if env_key:
        return env_key

    try:
        secret_key = str(st.secrets.get("GEMINI_API_KEY", "")).strip()
        return secret_key
    except Exception:
        return ""


def inject_dashboard_css() -> None:
    """Apply clean cybersecurity dashboard styling."""
    st.markdown(
        """
        <style>
        .shield-hero {
            background: linear-gradient(135deg, rgba(14, 165, 233, 0.14), rgba(16, 185, 129, 0.08));
            border: 1px solid rgba(56, 189, 248, 0.25);
            border-radius: 14px;
            padding: 1.25rem 1.5rem;
            margin-bottom: 1.25rem;
        }
        .shield-hero h1 {
            margin: 0;
            font-size: 2rem;
            letter-spacing: -0.02em;
        }
        .shield-hero p {
            margin: 0.35rem 0 0 0;
            opacity: 0.88;
            font-size: 0.98rem;
        }
        .kpi-card {
            background: rgba(30, 41, 59, 0.55);
            border: 1px solid rgba(148, 163, 184, 0.2);
            border-radius: 12px;
            padding: 0.95rem 1.1rem;
            height: 100%;
        }
        .kpi-label {
            font-size: 0.78rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            opacity: 0.75;
            margin-bottom: 0.25rem;
        }
        .kpi-value {
            font-size: 1.55rem;
            font-weight: 700;
            line-height: 1.2;
        }
        .risk-meter-wrap {
            background: rgba(15, 23, 42, 0.75);
            border: 1px solid rgba(148, 163, 184, 0.22);
            border-radius: 999px;
            height: 14px;
            width: 100%;
            overflow: hidden;
            margin: 0.75rem 0 0.35rem 0;
        }
        .risk-meter-fill {
            height: 100%;
            border-radius: 999px;
            transition: width 0.35s ease;
        }
        .verdict-box {
            border-radius: 12px;
            padding: 1.1rem 1.25rem;
            margin: 0.9rem 0 1rem 0;
        }
        .indicator-card {
            background: rgba(30, 41, 59, 0.48);
            border: 1px solid rgba(148, 163, 184, 0.2);
            border-radius: 10px;
            padding: 0.85rem 1rem;
            margin-bottom: 0.65rem;
        }
        .severity-pill {
            display: inline-block;
            font-size: 0.72rem;
            font-weight: 700;
            padding: 0.15rem 0.55rem;
            border-radius: 999px;
            margin-right: 0.45rem;
            text-transform: uppercase;
            letter-spacing: 0.04em;
        }
        .rec-item {
            background: rgba(16, 185, 129, 0.08);
            border-left: 3px solid #10b981;
            border-radius: 6px;
            padding: 0.7rem 0.9rem;
            margin-bottom: 0.55rem;
            font-size: 0.95rem;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def init_session_state() -> None:
    """Initialize session state keys safely."""
    if "content_type" not in st.session_state:
        st.session_state.content_type = CONTENT_TYPES[0]
    if "user_input" not in st.session_state:
        st.session_state.user_input = ""
    if "last_result" not in st.session_state:
        st.session_state.last_result = None
    if "last_meta" not in st.session_state:
        st.session_state.last_meta = None
    if "scan_history" not in st.session_state:
        st.session_state.scan_history = []


def render_sidebar(api_key_configured: bool) -> None:
    """Render sidebar with API status, risk legend, and sample tests."""
    with st.sidebar:
        st.markdown("### 🛡️ Threat Monitor")
        if api_key_configured:
            st.success("Gemini API Key: Connected")
        else:
            st.error("Gemini API Key: Missing")
            st.caption(
                "Set `GEMINI_API_KEY` as an environment variable or add it to "
                "Streamlit Secrets (`GEMINI_API_KEY = \"...\"`)."
            )

        st.divider()
        st.markdown("### 📊 Risk Level Guide")
        st.markdown(
            "- **0–24 (Low):** Few or no red flags spotted, still verify.\n"
            "- **25–49 (Medium):** Some suspicious cues; double-check first.\n"
            "- **50–74 (High):** Strong scam signs; avoid clicking or replying.\n"
            "- **75–100 (Critical):** Very likely a scam; block and delete."
        )

        st.divider()
        st.markdown("### 🧪 Try a Sample Scam")
        st.caption("Click any example below to test the scanner:")
        for label in CONTENT_TYPES:
            if st.button(f"Load {label}", use_container_width=True, key=f"sample_{label}"):
                st.session_state.content_type = label
                st.session_state.user_input = SAMPLE_INPUTS[label]
                st.rerun()

        st.divider()
        st.caption(
            "AI Scam Shield analyzes text & URL patterns only. "
            "It never visits live sites and never claims an unverified website is safe."
        )


def render_results(result: ScamAnalysisResult, content_type: str, submitted_text: str) -> None:
    """Render the cybersecurity risk dashboard for an analysis result."""
    style = RISK_STYLES[result.risk_level]
    accent = style["color"]

    st.markdown("### 🔍 Threat Analysis Dashboard")

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">Risk Score</div>
                <div class="kpi-value" style="color: {accent};">{result.risk_score} / 100</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col2:
        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">Risk Level</div>
                <div class="kpi-value" style="color: {accent};">{html.escape(result.risk_level)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col3:
        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">Content Type</div>
                <div class="kpi-value" style="font-size: 1.1rem; padding-top: 0.2rem;">{html.escape(content_type)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col4:
        st.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">Suspicious Signals</div>
                <div class="kpi-value">{len(result.suspicious_indicators)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown(
        f"""
        <div class="risk-meter-wrap" aria-label="Risk score meter">
            <div class="risk-meter-fill" style="width: {result.risk_score}%; background: {accent};"></div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        f"""
        <div class="verdict-box" style="background: {style['bg']}; border: 1px solid {style['border']};">
            <div style="font-size: 0.78rem; font-weight: 700; letter-spacing: 0.06em; color: {accent};">
                {style['badge']}
            </div>
            <h4 style="margin: 0.25rem 0 0.45rem 0;">{html.escape(result.verdict_headline)}</h4>
            <p style="margin: 0; line-height: 1.55;">{html.escape(result.simple_explanation)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if content_type == "Website URL" or contains_url(submitted_text):
        st.warning(result.verification_note, icon="⚠️")
    else:
        st.info(result.verification_note, icon="ℹ️")

    left_col, right_col = st.columns(2, gap="large")

    with left_col:
        st.markdown("#### 🚩 Suspicious Indicators")
        if result.suspicious_indicators:
            for item in result.suspicious_indicators:
                sev_color = SEVERITY_COLORS.get(item.severity, "#94a3b8")
                st.markdown(
                    f"""
                    <div class="indicator-card">
                        <div style="margin-bottom: 0.35rem;">
                            <span class="severity-pill" style="background: {sev_color}22; color: {sev_color}; border: 1px solid {sev_color}55;">
                                {html.escape(item.severity)}
                            </span>
                            <strong>{html.escape(item.indicator)}</strong>
                        </div>
                        <div style="font-size: 0.92rem; opacity: 0.92; line-height: 1.45;">
                            {html.escape(item.explanation)}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.success("No major suspicious indicators were detected in the text.")

    with right_col:
        st.markdown("#### ✅ Safety Recommendations")
        for idx, rec in enumerate(result.safety_recommendations, start=1):
            st.markdown(
                f"""
                <div class="rec-item">
                    <strong>{idx}.</strong> {html.escape(rec)}
                </div>
                """,
                unsafe_allow_html=True,
            )


def clear_inputs() -> None:
    """Callback to reset input text and displayed results before widgets re-render."""
    st.session_state.user_input = ""
    st.session_state.last_result = None
    st.session_state.last_meta = None


def render_history() -> None:
    """Display recent scans from the current browser session."""
    history = st.session_state.scan_history
    if not history:
        return

    with st.expander(f"🕒 Recent Scans This Session ({len(history)})", expanded=False):
        for entry in history:
            safe_preview = entry["preview"].replace("`", "'")
            st.markdown(
                f"- **{entry['time']}** · `{entry['type']}` · "
                f"**{entry['score']}/100 ({entry['level']})** — `{safe_preview}`"
            )


def main() -> None:
    """Run the AI Scam Shield Streamlit application."""
    inject_dashboard_css()
    init_session_state()

    api_key = get_gemini_api_key()
    render_sidebar(bool(api_key))

    st.markdown(
        """
        <div class="shield-hero">
            <h1>🛡️ AI Scam Shield</h1>
            <p>
                Spot phishing links, fake offers, and suspicious messages in seconds with
                plain-English explanations and safety steps.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    content_type = st.radio(
        "What would you like to check?",
        options=CONTENT_TYPES,
        horizontal=True,
        key="content_type",
    )

    placeholder = INPUT_PLACEHOLDERS[content_type]
    if content_type == "Website URL":
        user_input = st.text_input(
            "Paste the suspicious website URL",
            placeholder=placeholder,
            max_chars=MAX_INPUT_LENGTH,
            key="user_input",
        )
    else:
        user_input = st.text_area(
            f"Paste the {content_type.lower()} text below",
            placeholder=placeholder,
            height=160,
            max_chars=MAX_INPUT_LENGTH,
            key="user_input",
        )

    char_count = len((user_input or "").strip())
    st.caption(f"Characters: {char_count:,} / {MAX_INPUT_LENGTH:,}")

    btn_col1, btn_col2, _ = st.columns([1.4, 1, 4])
    with btn_col1:
        analyze_clicked = st.button("🔍 Analyze Threat", type="primary", use_container_width=True)
    with btn_col2:
        st.button("Clear", use_container_width=True, on_click=clear_inputs)

    if analyze_clicked:
        is_valid, normalized_input, validation_error = validate_input(content_type, user_input)
        if not is_valid:
            st.error(validation_error)
        elif not api_key:
            st.error(
                "Missing `GEMINI_API_KEY`. Please set it in your environment variables "
                "or Streamlit Cloud Secrets before running an analysis."
            )
        else:
            with st.spinner("Scanning content for scam patterns with Google Gemini..."):
                try:
                    analysis = analyze_content(
                        content_type=content_type,
                        cleaned_input=normalized_input,
                        api_key=api_key,
                    )
                except AnalyzerConfigError as err:
                    st.error(f"Configuration Error: {err}")
                except AnalyzerRuntimeError as err:
                    st.error(f"Analysis Error: {err}")
                else:
                    st.session_state.last_result = analysis
                    st.session_state.last_meta = {
                        "content_type": content_type,
                        "submitted_text": normalized_input,
                    }
                    preview = normalized_input.replace("\n", " ")[:70]
                    if len(normalized_input) > 70:
                        preview += "..."
                    st.session_state.scan_history.insert(
                        0,
                        {
                            "time": datetime.now().strftime("%H:%M:%S"),
                            "type": content_type,
                            "score": analysis.risk_score,
                            "level": analysis.risk_level,
                            "preview": preview,
                        },
                    )
                    st.session_state.scan_history = st.session_state.scan_history[:10]

    if st.session_state.last_result is not None and st.session_state.last_meta is not None:
        st.divider()
        render_results(
            result=st.session_state.last_result,
            content_type=st.session_state.last_meta["content_type"],
            submitted_text=st.session_state.last_meta["submitted_text"],
        )

    render_history()


if __name__ == "__main__":
    main()
