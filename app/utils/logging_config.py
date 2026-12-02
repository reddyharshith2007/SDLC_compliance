"""Structured logging configuration with secret and sensitive-payload redaction."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import datetime, timezone
from typing import Any, Mapping

_REDACTED = "[REDACTED]"

_SENSITIVE_KEY_FRAGMENTS: tuple[str, ...] = (
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "token",
    "authorization",
    "auth_header",
    "credential",
    "private_key",
    "raw_payload",
    "payload",
    "code_diff",
    "requirements",
    "design_notes",
    "test_logs",
    "release_metadata",
)

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(bearer\s+)[a-z0-9\-._~+/]+=*"),
    re.compile(r"\bsk-[A-Za-z0-9\-_]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(
        r"(?i)((?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"]?)([^\s'\",;}{]+)"
    ),
)

_STANDARD_RECORD_ATTRS: frozenset[str] = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
    }
)


def redact_sensitive_text(text: str) -> str:
    """Redact common API keys, tokens, and credential assignments from text.

    Args:
        text: Input string that may contain sensitive tokens.

    Returns:
        Sanitized string with matched secret segments replaced.
    """
    sanitized = text
    for index, pattern in enumerate(_SECRET_PATTERNS):
        if index in (0, 6):
            sanitized = pattern.sub(rf"\1{_REDACTED}", sanitized)
        else:
            sanitized = pattern.sub(_REDACTED, sanitized)
    return sanitized


def sanitize_log_value(key: str, value: Any) -> Any:
    """Sanitize a structured log field value based on its key and content.

    Args:
        key: Field name in the structured log payload.
        value: Associated field value.

    Returns:
        Redacted placeholder for sensitive keys, or sanitized value.
    """
    lowered = key.lower()
    if any(fragment in lowered for fragment in _SENSITIVE_KEY_FRAGMENTS):
        return _REDACTED
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if isinstance(value, Mapping):
        return sanitize_log_extra(value)
    if isinstance(value, (list, tuple)):
        return [sanitize_log_value(key, item) for item in value]
    return value


def sanitize_log_extra(extra: Mapping[str, Any]) -> dict[str, Any]:
    """Return a sanitized copy of structured log metadata.

    Args:
        extra: Mapping of structured context fields.

    Returns:
        Dictionary safe for emission into application logs.
    """
    return {str(k): sanitize_log_value(str(k), v) for k, v in extra.items()}


class SensitiveDataFilter(logging.Filter):
    """Logging filter that strips secrets and raw payloads from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Sanitize record message, arguments, and extra attributes in place.

        Args:
            record: LogRecord about to be emitted.

        Returns:
            Always True so sanitized records continue through the pipeline.
        """
        try:
            rendered = record.getMessage()
            record.msg = redact_sensitive_text(rendered)
            record.args = ()
        except Exception:
            record.msg = redact_sensitive_text(str(record.msg))
            record.args = ()

        for attr_name in list(record.__dict__.keys()):
            if attr_name not in _STANDARD_RECORD_ATTRS:
                record.__dict__[attr_name] = sanitize_log_value(
                    attr_name, record.__dict__[attr_name]
                )
        return True


class StructuredJsonFormatter(logging.Formatter):
    """Formats log records as compact, machine-parseable JSON lines."""

    def format(self, record: logging.LogRecord) -> str:
        """Serialize a LogRecord into a JSON log line.

        Args:
            record: LogRecord instance to format.

        Returns:
            JSON string representing the structured log event.
        """
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(
                record.created, tz=timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_sensitive_text(record.getMessage()),
        }

        for attr_name, attr_value in record.__dict__.items():
            if attr_name not in _STANDARD_RECORD_ATTRS and not attr_name.startswith("_"):
                payload[attr_name] = sanitize_log_value(attr_name, attr_value)

        if record.exc_info:
            payload["exception"] = redact_sensitive_text(
                self.formatException(record.exc_info)
            )

        return json.dumps(payload, default=str, ensure_ascii=False)


class ReadableStructuredFormatter(logging.Formatter):
    """Human-readable formatter preserving structured context fields."""

    def format(self, record: logging.LogRecord) -> str:
        """Format a LogRecord as a readable single line with sanitized extras.

        Args:
            record: LogRecord instance to format.

        Returns:
            Formatted log string.
        """
        timestamp = datetime.fromtimestamp(record.created, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        extras = {
            k: sanitize_log_value(k, v)
            for k, v in record.__dict__.items()
            if k not in _STANDARD_RECORD_ATTRS and not k.startswith("_")
        }
        extra_str = f" | {json.dumps(extras, default=str)}" if extras else ""
        base = f"{timestamp} [{record.levelname}] {record.name}: {redact_sensitive_text(record.getMessage())}{extra_str}"
        if record.exc_info:
            base = f"{base}\n{redact_sensitive_text(self.formatException(record.exc_info))}"
        return base


def configure_logging(level: str = "INFO", log_json: bool = True) -> None:
    """Configure root application logging with redaction and structured output.

    Args:
        level: Standard Python logging level name (e.g., INFO, DEBUG, WARNING).
        log_json: When True, emit JSON lines; otherwise emit readable lines.
    """
    resolved_level = getattr(logging, level.strip().upper(), logging.INFO)
    root_logger = logging.getLogger("ai_sdl_compliance")
    root_logger.setLevel(resolved_level)
    root_logger.propagate = False

    # Replace existing handlers cleanly so repeated calls remain idempotent.
    for existing in list(root_logger.handlers):
        root_logger.removeHandler(existing)

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(resolved_level)
    handler.addFilter(SensitiveDataFilter())
    handler.setFormatter(
        StructuredJsonFormatter() if log_json else ReadableStructuredFormatter()
    )
    root_logger.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    """Return a namespaced logger under the application root logger.

    Args:
        name: Module or component name (typically ``__name__``).

    Returns:
        Configured ``logging.Logger`` instance.
    """
    root_logger = logging.getLogger("ai_sdl_compliance")
    if not root_logger.handlers:
        configure_logging()

    normalized = name.strip()
    if normalized.startswith("ai_sdl_compliance"):
        return logging.getLogger(normalized)
    return logging.getLogger(f"ai_sdl_compliance.{normalized}")
