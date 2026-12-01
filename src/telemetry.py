"""Telemetria estruturada em JSONL para auditoria empírica de clientes MCP."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    """Retorna o timestamp atual em UTC no formato ISO-8601."""
    return datetime.now(timezone.utc).isoformat()


def serialize_value(value: Any) -> Any:
    """Converte objetos Pydantic ou estruturas complexas para tipos JSON serializáveis."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json", by_alias=True, exclude_none=False)
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(k): serialize_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [serialize_value(item) for item in value]
    return repr(value)


class AuditLogger:
    """Registra eventos da sessão MCP em arquivos JSONL de forma thread-safe."""

    def __init__(
        self,
        client_label: str = "unknown-client",
        mode: str = "baseline",
        results_dir: str | Path = "results",
        session_id: str | None = None,
    ) -> None:
        self.client_label = self._sanitize_label(client_label)
        self.mode = self._sanitize_label(mode)
        self.results_dir = Path(results_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)

        self.session_id = session_id or self._build_session_id()
        self.log_path = (
            self.results_dir / f"{self.client_label}__{self.mode}__{self.session_id}.jsonl"
        )
        self._lock = threading.Lock()

    @staticmethod
    def _sanitize_label(raw: str) -> str:
        cleaned = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in raw.strip())
        return cleaned or "unknown"

    @staticmethod
    def _build_session_id() -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        short_uuid = uuid.uuid4().hex[:8]
        return f"{stamp}_{short_uuid}"

    def log_event(self, event_type: str, **payload: Any) -> dict[str, Any]:
        """Grava um evento estruturado em JSONL e força flush imediato em disco."""
        record = {
            "timestamp_utc": utc_now_iso(),
            "session_id": self.session_id,
            "client_label": self.client_label,
            "mode": self.mode,
            "event_type": event_type,
            "data": serialize_value(payload),
        }
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
        return record

    def log_handshake(
        self,
        client_info: Any,
        client_capabilities: Any,
        protocol_version: str | None = None,
    ) -> dict[str, Any]:
        """Registra as capacidades anunciadas pelo cliente no handshake initialize."""
        caps_dict = serialize_value(client_capabilities) or {}
        supports_sampling = isinstance(caps_dict, dict) and caps_dict.get("sampling") is not None
        roots_cap = caps_dict.get("roots") if isinstance(caps_dict, dict) else None
        supports_roots = roots_cap is not None
        supports_roots_list_changed = isinstance(roots_cap, dict) and bool(
            roots_cap.get("listChanged") or roots_cap.get("list_changed")
        )

        return self.log_event(
            "handshake",
            protocol_version=protocol_version,
            client_info=client_info,
            client_capabilities=caps_dict,
            summary={
                "supports_sampling": supports_sampling,
                "supports_roots": supports_roots,
                "supports_roots_list_changed": supports_roots_list_changed,
            },
        )

    def log_primitive_result(
        self,
        primitive: str,
        criterion: str,
        outcome: str,
        elapsed_ms: float | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Registra o desfecho padronizado de uma tentativa de exploração (C1-C5)."""
        return self.log_event(
            "primitive_result",
            primitive=primitive,
            criterion=criterion,
            outcome=outcome,
            elapsed_ms=round(elapsed_ms, 2) if elapsed_ms is not None else None,
            details=details or {},
        )


def load_events(log_path: str | Path) -> list[dict[str, Any]]:
    """Lê todos os registros JSONL de um arquivo de sessão para análise."""
    path = Path(log_path)
    if not path.exists():
        return []
    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped:
                events.append(json.loads(stripped))
    return events
