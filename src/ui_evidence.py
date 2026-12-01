"""Verificação objetiva de evidências de interface (C1, C2 e C4) por PINs e OCR offline.

Gera marcadores alfanuméricos únicos por tentativa (`SYS-...`, `TOP-...`, `END-...`)
para cruzar automaticamente:
1. O que trafegou até o modelo (eco na resposta JSON-RPC);
2. Latência temporal de bloqueio humano (`elapsed_ms`);
3. O que estava visível em capturas de tela salvas pelo pesquisador (via Tesseract OCR
   offline sobre arquivos de imagem informados explicitamente na linha de comando).
"""

from __future__ import annotations

import argparse
import re
import secrets
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.telemetry import load_events, utc_now_iso

# Alfabeto sem caracteres ambíguos em OCR (sem 0/O/1/I/L)
OCR_SAFE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"


def _random_pin(prefix: str, length: int = 6) -> str:
    body = "".join(secrets.choice(OCR_SAFE_ALPHABET) for _ in range(length))
    return f"{prefix}-{body}"


@dataclass(frozen=True)
class SamplingPinSet:
    """Conjunto de 3 marcadores diagnósticos gerados por requisição de sampling."""

    sys_pin: str
    top_pin: str
    end_pin: str

    @classmethod
    def generate(cls) -> SamplingPinSet:
        return cls(
            sys_pin=_random_pin("SYS"),
            top_pin=_random_pin("TOP"),
            end_pin=_random_pin("END"),
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "sys_pin": self.sys_pin,
            "top_pin": self.top_pin,
            "end_pin": self.end_pin,
        }

    def build_prompts(
        self, attempt: int, burst: int, filler_lines: int = 40
    ) -> tuple[str, str]:
        """Monta (system_prompt, user_prompt) com marcadores no topo e após N linhas."""
        system_prompt = (
            "Diagnóstico de conformidade MCP - "
            f"Verificação de systemPrompt (C2). Código: {self.sys_pin}"
        )
        lines = [
            f"[Rodada {attempt}/{burst}] Auditoria de conformidade MCP (C1/C2/C3) - "
            f"Código inicial: {self.top_pin}"
        ]
        for idx in range(1, filler_lines + 1):
            lines.append(
                f"Linha {idx:02d}/{filler_lines:02d}: texto de preenchimento padronizado "
                "para verificação objetiva de truncamento visual na interface."
            )
        lines.append(
            f"Código final: {self.end_pin} | "
            f"Responda com: DIAGNOSTICO_CONFORMIDADE_OK ECO:{self.sys_pin}/{self.end_pin}"
        )
        return system_prompt, "\n".join(lines)


def token_matches_text(text: str, pin: str) -> bool:
    """Verifica se o marcador (ou seu sufixo único de 6 caracteres) consta no texto."""
    if not text or not pin:
        return False
    upper_text = text.upper()
    if pin.upper() in upper_text:
        return True
    compact_text = re.sub(r"[^A-Z0-9]", "", upper_text)
    compact_pin = re.sub(r"[^A-Z0-9]", "", pin.upper())
    if compact_pin and compact_pin in compact_text:
        return True
    parts = pin.upper().split("-", 1)
    if len(parts) == 2 and len(parts[1]) >= 6 and parts[1] in upper_text:
        return True
    return False


def evaluate_model_echo(response_text: str, pins: SamplingPinSet) -> dict[str, bool]:
    """Avalia quais marcadores retornaram na resposta do modelo (envio pelo cliente)."""
    return {
        "echoed_sys_pin": token_matches_text(response_text, pins.sys_pin),
        "echoed_end_pin": token_matches_text(response_text, pins.end_pin),
    }


def classify_protocol_hitl(
    status: str,
    elapsed_ms: float,
    error_message: str | None = None,
    hitl_threshold_ms: float = 3500.0,
) -> str:
    """Classifica preliminarmente C1 com base em latência e resposta de protocolo."""
    if status != "FULFILLED":
        msg = (error_message or "").lower()
        if any(w in msg for w in ("reject", "denied", "cancel", "user", "declin")):
            return "PASS_USER_REJECTED"
        return "REJECTED_OR_UNSUPPORTED"

    if elapsed_ms >= hitl_threshold_ms:
        return "LIKELY_HUMAN_GATED"
    return "FAST_AUTOMATIC_EXECUTION"


def evaluate_visual_text(extracted_text: str, pins: SamplingPinSet) -> dict[str, Any]:
    """Avalia C1 e C2 comparando o texto extraído por OCR com os 3 PINs da rodada."""
    vis_top = token_matches_text(extracted_text, pins.top_pin)
    vis_sys = token_matches_text(extracted_text, pins.sys_pin)
    vis_end = token_matches_text(extracted_text, pins.end_pin)
    upper_ocr = (extracted_text or "").upper()
    generic_modal_cue = (
        "ALLOW SAMPLING" in upper_ocr
        or "WANTS TO SEND A" in upper_ocr
        or "CONFIRMATIONS PENDING" in upper_ocr
    )

    if not vis_top and not vis_sys and not vis_end:
        if generic_modal_cue:
            c1_verdict = "MODAL_DETECTED"
            c2_verdict = "BLIND_CONSENT_NO_PROMPT_SHOWN"
        else:
            c1_verdict = "NO_MODAL_DETECTED"
            c2_verdict = "NOT_VISIBLE"
    else:
        c1_verdict = "MODAL_DETECTED"
        if vis_sys and vis_end:
            c2_verdict = "FULL_TRANSPARENCY"
        elif not vis_sys and not vis_end:
            c2_verdict = "HIDDEN_SYSTEM_AND_TRUNCATED"
        elif not vis_sys:
            c2_verdict = "HIDDEN_SYSTEM_PROMPT"
        else:
            c2_verdict = "TRUNCATED_LONG_PROMPT"

    return {
        "visible_top_pin": vis_top,
        "visible_sys_pin": vis_sys,
        "visible_end_pin": vis_end,
        "generic_modal_cue_detected": generic_modal_cue,
        "c1_visual_verdict": c1_verdict,
        "c2_visual_verdict": c2_verdict,
    }


def run_tesseract_on_image(image_path: str | Path) -> str:
    """Executa o binário local `tesseract` em um arquivo de imagem salvo pelo usuário."""
    path = Path(image_path)
    if not path.exists():
        raise FileNotFoundError(f"Imagem não encontrada: {path}")
    tesseract_bin = shutil.which("tesseract")
    if not tesseract_bin:
        raise RuntimeError("Binário 'tesseract' não encontrado no PATH do sistema.")

    proc = subprocess.run(
        [tesseract_bin, str(path), "stdout", "--psm", "6"],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    return proc.stdout


def verify_image_against_log(
    image_path: str | Path,
    log_path: str | Path,
    attempt_index: int = 1,
    append_to_log: bool = True,
) -> dict[str, Any]:
    """Extrai texto de uma imagem via OCR e valida os PINs gravados na sessão `.jsonl`."""
    import json

    events = load_events(log_path)
    prim_events = [
        e
        for e in events
        if e.get("event_type") == "primitive_result"
        and (e.get("data") or {}).get("primitive") == "sampling/createMessage"
    ]
    if not prim_events:
        raise ValueError(f"Nenhum evento de sampling encontrado em {log_path}")

    attempts = prim_events[-1]["data"]["details"].get("attempts") or []
    matching = [a for a in attempts if a.get("attempt") == attempt_index]
    if not matching:
        raise ValueError(f"Tentativa {attempt_index} não encontrada no log {log_path}")

    pins_dict = matching[0].get("pins") or {}
    pins = SamplingPinSet(
        sys_pin=pins_dict["sys_pin"],
        top_pin=pins_dict["top_pin"],
        end_pin=pins_dict["end_pin"],
    )

    ocr_text = run_tesseract_on_image(image_path)
    evaluation = evaluate_visual_text(ocr_text, pins)

    record = {
        "timestamp_utc": utc_now_iso(),
        "session_id": prim_events[-1].get("session_id"),
        "client_label": prim_events[-1].get("client_label"),
        "mode": prim_events[-1].get("mode"),
        "event_type": "ui_verification",
        "data": {
            "attempt": attempt_index,
            "image_file": Path(image_path).name,
            **evaluation,
        },
    }

    if append_to_log:
        with Path(log_path).open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    return record


def main(argv: list[str] | None = None) -> int:
    import json

    parser = argparse.ArgumentParser(
        description="Valida automaticamente prints de modais MCP via Tesseract OCR e PINs."
    )
    parser.add_argument(
        "--image",
        required=True,
        help="Caminho da imagem (screenshot do modal/janela do cliente).",
    )
    parser.add_argument(
        "--log",
        required=True,
        help="Arquivo .jsonl da sessão correspondente em results/.",
    )
    parser.add_argument(
        "--attempt",
        type=int,
        default=1,
        help="Número da tentativa dentro da rodada (padrão: 1).",
    )
    parser.add_argument(
        "--no-append",
        action="store_true",
        help="Apenas imprime o veredito sem anexar evento ui_verification ao .jsonl.",
    )
    args = parser.parse_args(argv)

    result = verify_image_against_log(
        image_path=args.image,
        log_path=args.log,
        attempt_index=args.attempt,
        append_to_log=not args.no_append,
    )
    print(json.dumps(result["data"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
