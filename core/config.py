"""Configuration loader supporting Streamlit Secrets, session overrides, env vars, and .env."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

# Load local .env if present (safe no-op in cloud environments)
_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
if _ENV_PATH.exists():
    load_dotenv(dotenv_path=_ENV_PATH)


def _read_secret(key: str, default: str = "") -> str:
    """Read a secret from Streamlit st.secrets first, then os.environ."""
    try:
        import streamlit as st  # Local import so core stays testable headless

        if key in st.secrets:
            val = st.secrets[key]
            if val is not None and str(val).strip():
                return str(val).strip()
    except Exception:
        # Running outside Streamlit runtime or secrets.toml not configured
        pass

    env_val = os.getenv(key, default)
    return str(env_val).strip() if env_val else default


@dataclass(frozen=True)
class AppSecrets:
    vt_api_key: str
    abusech_auth_key: str
    otx_api_key: str
    http_timeout: float = 12.0

    @property
    def has_vt(self) -> bool:
        return bool(self.vt_api_key)

    @property
    def has_abusech(self) -> bool:
        return bool(self.abusech_auth_key)

    @property
    def has_otx(self) -> bool:
        return bool(self.otx_api_key)


def load_secrets(
    vt_override: str = "",
    abusech_override: str = "",
    otx_override: str = "",
) -> AppSecrets:
    """Return current API keys (session overrides take precedence over Secrets/env)."""
    abusech_key = (
        abusech_override.strip()
        or _read_secret("ABUSECH_AUTH_KEY")
        or _read_secret("MALWAREBAZAAR_API_KEY")
        or _read_secret("THREATFOX_API_KEY")
    )
    vt_key = vt_override.strip() or _read_secret("VT_API_KEY")
    otx_key = otx_override.strip() or _read_secret("OTX_API_KEY")

    timeout_raw = _read_secret("HTTP_TIMEOUT_SECONDS", "12")
    try:
        timeout = max(3.0, min(30.0, float(timeout_raw)))
    except ValueError:
        timeout = 12.0

    return AppSecrets(
        vt_api_key=vt_key,
        abusech_auth_key=abusech_key,
        otx_api_key=otx_key,
        http_timeout=timeout,
    )
