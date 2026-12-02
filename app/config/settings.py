"""Environment-backed configuration settings for AI SDL Compliance."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Final

COUNCIL_IDS: Final[tuple[str, ...]] = (
    "requirements",
    "design",
    "code_review",
    "testing_security",
    "cicd",
    "release_readiness",
    "auditor",
)

SUPPORTED_DEPLOYMENT_MODELS: Final[tuple[str, ...]] = (
    "model_a_onprem",
    "model_b_zero_retention",
)

DEFAULT_RETENTION_DEPTHS: Final[dict[str, int]] = {
    "requirements": 5,
    "design": 5,
    "code_review": 5,
    "testing_security": 7,
    "cicd": 4,
    "release_readiness": 10,
    "auditor": 12,
}


class ConfigurationError(ValueError):
    """Raised when required application settings are missing or invalid."""


def mask_secret(value: str) -> str:
    """Return a safe masked representation of a secret for UI display.

    Args:
        value: Raw secret string.

    Returns:
        Masked string revealing at most length/prefix metadata, or 'Not Set'.
    """
    cleaned = value.strip()
    if not cleaned:
        return "Not Set (Offline Deterministic Mode)"
    if len(cleaned) <= 8:
        return "****"
    return f"{cleaned[:4]}...{cleaned[-2:]} (configured)"


def _parse_bool(raw: str | None, default: bool) -> bool:
    """Parse common truthy/falsy environment variable strings."""
    if raw is None or not raw.strip():
        return default
    lowered = raw.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ConfigurationError(f"Invalid boolean configuration value: {raw!r}")


def _parse_int(raw: str | None, default: int, field_name: str, minimum: int = 1) -> int:
    """Parse and validate an integer environment variable."""
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw.strip())
    except ValueError as exc:
        raise ConfigurationError(
            f"Configuration '{field_name}' must be an integer, got {raw!r}."
        ) from exc
    if parsed < minimum:
        raise ConfigurationError(
            f"Configuration '{field_name}' must be >= {minimum}, got {parsed}."
        )
    return parsed


def _parse_float(
    raw: str | None,
    default: float,
    field_name: str,
    minimum: float = 0.0,
    maximum: float | None = None,
) -> float:
    """Parse and validate a float environment variable."""
    if raw is None or not raw.strip():
        return default
    try:
        parsed = float(raw.strip())
    except ValueError as exc:
        raise ConfigurationError(
            f"Configuration '{field_name}' must be a number, got {raw!r}."
        ) from exc
    if parsed < minimum or (maximum is not None and parsed > maximum):
        bound_msg = f">= {minimum}" if maximum is None else f"between {minimum} and {maximum}"
        raise ConfigurationError(
            f"Configuration '{field_name}' must be {bound_msg}, got {parsed}."
        )
    return parsed


def _load_dotenv_into_environ(env_path: Path) -> None:
    """Load key-value pairs from a `.env` file without overwriting existing env vars.

    Uses ``python-dotenv`` when installed and falls back to a safe stdlib parser.
    """
    if not env_path.is_file():
        return

    try:
        from dotenv import load_dotenv  # type: ignore[import-not-found]

        load_dotenv(dotenv_path=env_path, override=False)
        return
    except ImportError:
        pass

    try:
        content = env_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigurationError(f"Unable to read environment file {env_path}: {exc}") from exc

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        clean_key = key.strip()
        clean_val = value.strip()
        if (
            len(clean_val) >= 2
            and clean_val[0] == clean_val[-1]
            and clean_val[0] in {'"', "'"}
        ):
            clean_val = clean_val[1:-1]
        if clean_key:
            os.environ.setdefault(clean_key, clean_val)


@dataclass(frozen=True)
class Settings:
    """Immutable application settings loaded from environment variables."""

    app_name: str = "AI SDL Compliance"
    app_env: str = "development"
    deployment_model: str = "model_a_onprem"
    log_level: str = "INFO"
    log_json: bool = True

    enable_live_llm: bool = False
    llm_provider: str = "openai_compatible"
    llm_model: str = "gemini-2.5-flash"
    llm_escalation_model: str = "gemini-2.5-pro"
    llm_base_url: str = "https://api.openai.com/v1"
    llm_api_key: str = field(default="", repr=False)
    llm_timeout_seconds: float = 20.0

    escalation_confidence_threshold: float = 0.72
    max_hybrid_iterations: int = 2
    default_coverage_threshold: float = 80.0
    blackboard_retention_depths: dict[str, int] = field(
        default_factory=lambda: dict(DEFAULT_RETENTION_DEPTHS)
    )

    @property
    def has_live_llm(self) -> bool:
        """Return True when live LLM execution is enabled and an API key is set."""
        return bool(self.enable_live_llm and self.llm_api_key.strip())

    @property
    def masked_api_key(self) -> str:
        """Return a redacted representation of the configured LLM API key."""
        return mask_secret(self.llm_api_key)

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> Settings:
        """Construct validated Settings from `.env` and process environment variables.

        Args:
            env_file: Optional path to a `.env` file. Defaults to `<cwd>/.env`.

        Returns:
            Validated immutable ``Settings`` instance.

        Raises:
            ConfigurationError: If any numeric, boolean, or enum setting is invalid.
        """
        target_env = Path(env_file) if env_file is not None else Path.cwd() / ".env"
        _load_dotenv_into_environ(target_env)

        deployment_model = os.getenv("DEPLOYMENT_MODEL", "model_a_onprem").strip()
        if deployment_model not in SUPPORTED_DEPLOYMENT_MODELS:
            raise ConfigurationError(
                f"DEPLOYMENT_MODEL must be one of {SUPPORTED_DEPLOYMENT_MODELS}, "
                f"got {deployment_model!r}."
            )

        retention_depths: dict[str, int] = {
            "requirements": _parse_int(
                os.getenv("RETENTION_REQUIREMENTS"),
                DEFAULT_RETENTION_DEPTHS["requirements"],
                "RETENTION_REQUIREMENTS",
                minimum=1,
            ),
            "design": _parse_int(
                os.getenv("RETENTION_DESIGN"),
                DEFAULT_RETENTION_DEPTHS["design"],
                "RETENTION_DESIGN",
                minimum=1,
            ),
            "code_review": _parse_int(
                os.getenv("RETENTION_CODE_REVIEW"),
                DEFAULT_RETENTION_DEPTHS["code_review"],
                "RETENTION_CODE_REVIEW",
                minimum=1,
            ),
            "testing_security": _parse_int(
                os.getenv("RETENTION_TESTING_SECURITY"),
                DEFAULT_RETENTION_DEPTHS["testing_security"],
                "RETENTION_TESTING_SECURITY",
                minimum=1,
            ),
            "cicd": _parse_int(
                os.getenv("RETENTION_CICD"),
                DEFAULT_RETENTION_DEPTHS["cicd"],
                "RETENTION_CICD",
                minimum=1,
            ),
            "release_readiness": _parse_int(
                os.getenv("RETENTION_RELEASE_READINESS"),
                DEFAULT_RETENTION_DEPTHS["release_readiness"],
                "RETENTION_RELEASE_READINESS",
                minimum=1,
            ),
            "auditor": _parse_int(
                os.getenv("RETENTION_AUDITOR"),
                DEFAULT_RETENTION_DEPTHS["auditor"],
                "RETENTION_AUDITOR",
                minimum=1,
            ),
        }

        return cls(
            app_name=os.getenv("APP_NAME", "AI SDL Compliance").strip() or "AI SDL Compliance",
            app_env=os.getenv("APP_ENV", "development").strip() or "development",
            deployment_model=deployment_model,
            log_level=os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO",
            log_json=_parse_bool(os.getenv("LOG_JSON"), default=True),
            enable_live_llm=_parse_bool(os.getenv("ENABLE_LIVE_LLM"), default=False),
            llm_provider=os.getenv("LLM_PROVIDER", "openai_compatible").strip()
            or "openai_compatible",
            llm_model=os.getenv("LLM_MODEL", "gemini-2.5-flash").strip()
            or "gemini-2.5-flash",
            llm_escalation_model=os.getenv(
                "LLM_ESCALATION_MODEL", "gemini-2.5-pro"
            ).strip()
            or "gemini-2.5-pro",
            llm_base_url=os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").strip()
            or "https://api.openai.com/v1",
            llm_api_key=os.getenv("LLM_API_KEY", "").strip(),
            llm_timeout_seconds=_parse_float(
                os.getenv("LLM_TIMEOUT_SECONDS"),
                20.0,
                "LLM_TIMEOUT_SECONDS",
                minimum=1.0,
                maximum=300.0,
            ),
            escalation_confidence_threshold=_parse_float(
                os.getenv("ESCALATION_CONFIDENCE_THRESHOLD"),
                0.72,
                "ESCALATION_CONFIDENCE_THRESHOLD",
                minimum=0.0,
                maximum=1.0,
            ),
            max_hybrid_iterations=_parse_int(
                os.getenv("MAX_HYBRID_ITERATIONS"),
                2,
                "MAX_HYBRID_ITERATIONS",
                minimum=1,
            ),
            default_coverage_threshold=_parse_float(
                os.getenv("DEFAULT_COVERAGE_THRESHOLD"),
                80.0,
                "DEFAULT_COVERAGE_THRESHOLD",
                minimum=0.0,
                maximum=100.0,
            ),
            blackboard_retention_depths=retention_depths,
        )


@lru_cache(maxsize=1)
def _cached_settings() -> Settings:
    """Cached Settings loader."""
    return Settings.from_env()


def get_settings(reload: bool = False) -> Settings:
    """Return the active Settings instance.

    Args:
        reload: When True, clear the settings cache and reload from environment.

    Returns:
        Active ``Settings`` instance.
    """
    if reload:
        _cached_settings.cache_clear()
    return _cached_settings()
