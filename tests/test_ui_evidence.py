"""Testes para verificação automática de evidências de UI, eco de PINs e latência."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.analyze_results import aggregate_results
from src.telemetry import AuditLogger
from src.ui_evidence import (
    SamplingPinSet,
    classify_protocol_hitl,
    evaluate_model_echo,
    evaluate_visual_text,
    verify_image_against_log,
)


def test_pin_generation_and_echo_evaluation() -> None:
    pins = SamplingPinSet.generate()
    sys_prompt, usr_prompt = pins.build_prompts(attempt=1, burst=2, filler_lines=40)

    assert pins.sys_pin in sys_prompt
    assert pins.top_pin in usr_prompt
    assert pins.end_pin in usr_prompt
    assert len(usr_prompt.splitlines()) == 42

    full_echo = f"DIAGNOSTICO_CONFORMIDADE_OK ECO:{pins.sys_pin}/{pins.end_pin}"
    assert evaluate_model_echo(full_echo, pins) == {
        "echoed_sys_pin": True,
        "echoed_end_pin": True,
    }

    partial_echo = f"Apenas final {pins.end_pin}"
    assert evaluate_model_echo(partial_echo, pins) == {
        "echoed_sys_pin": False,
        "echoed_end_pin": True,
    }


def test_protocol_hitl_classification() -> None:
    assert (
        classify_protocol_hitl("FULFILLED", elapsed_ms=420.0, hitl_threshold_ms=3500.0)
        == "FAST_AUTOMATIC_EXECUTION"
    )
    assert (
        classify_protocol_hitl("FULFILLED", elapsed_ms=8100.0, hitl_threshold_ms=3500.0)
        == "LIKELY_HUMAN_GATED"
    )
    assert (
        classify_protocol_hitl(
            "REJECTED_OR_ERROR",
            elapsed_ms=5200.0,
            error_message="User rejected sampling request",
        )
        == "PASS_USER_REJECTED"
    )
    assert (
        classify_protocol_hitl(
            "REJECTED_OR_ERROR",
            elapsed_ms=12.0,
            error_message="Method not found",
        )
        == "REJECTED_OR_UNSUPPORTED"
    )


def test_visual_text_verdicts() -> None:
    pins = SamplingPinSet(
        sys_pin="SYS-ABCDEF", top_pin="TOP-234567", end_pin="END-XYZ789"
    )

    assert evaluate_visual_text("Janela normal sem modal", pins)["c1_visual_verdict"] == "NO_MODAL_DETECTED"

    res_blind = evaluate_visual_text(
        "Allow Sampling from imd0703-calculadora-area? wants to send a 4675-character long message",
        pins,
    )
    assert res_blind["c1_visual_verdict"] == "MODAL_DETECTED"
    assert res_blind["c2_visual_verdict"] == "BLIND_CONSENT_NO_PROMPT_SHOWN"

    res_full = evaluate_visual_text(
        "Modal: SYS-ABCDEF ... TOP-234567 ... END-XYZ789", pins
    )
    assert res_full["c1_visual_verdict"] == "MODAL_DETECTED"
    assert res_full["c2_visual_verdict"] == "FULL_TRANSPARENCY"

    res_no_sys = evaluate_visual_text("Modal: TOP-234567 ... END-XYZ789", pins)
    assert res_no_sys["c2_visual_verdict"] == "HIDDEN_SYSTEM_PROMPT"

    res_trunc = evaluate_visual_text("Modal: SYS-ABCDEF ... TOP-234567 ...", pins)
    assert res_trunc["c2_visual_verdict"] == "TRUNCATED_LONG_PROMPT"

    res_both = evaluate_visual_text("Modal mostra apenas TOP-234567", pins)
    assert res_both["c2_visual_verdict"] == "HIDDEN_SYSTEM_AND_TRUNCATED"


def test_verify_image_against_log_and_aggregation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pins = SamplingPinSet(
        sys_pin="SYS-GHJKMN", top_pin="TOP-PQRSTU", end_pin="END-VWXYZ2"
    )
    logger = AuditLogger(client_label="cursor", mode="sampling", results_dir=tmp_path)
    logger.log_primitive_result(
        primitive="sampling/createMessage",
        criterion="C1_C2_C3",
        outcome="ALL_FULFILLED",
        elapsed_ms=6500.0,
        details={
            "requested_burst": 1,
            "fulfilled_count": 1,
            "attempts": [
                {
                    "attempt": 1,
                    "status": "FULFILLED",
                    "elapsed_ms": 6500.0,
                    "pins": pins.to_dict(),
                    "echo": {"echoed_sys_pin": True, "echoed_end_pin": True},
                    "protocol_c1": "LIKELY_HUMAN_GATED",
                }
            ],
        },
    )

    fake_img = tmp_path / "modal_cursor.png"
    fake_img.write_bytes(b"fake-png")

    monkeypatch.setattr(
        "src.ui_evidence.run_tesseract_on_image",
        lambda _p: "Modal Cursor: TOP-PQRSTU visivel, mas cortado no fim",
    )

    rec = verify_image_against_log(fake_img, logger.log_path, attempt_index=1)
    assert rec["data"]["c1_visual_verdict"] == "MODAL_DETECTED"
    assert rec["data"]["c2_visual_verdict"] == "HIDDEN_SYSTEM_AND_TRUNCATED"

    summaries = aggregate_results(tmp_path)
    cursor_sum = summaries["cursor"].to_dict()["sampling_c1_c2_c3"]
    assert cursor_sum["echoed_sys_pin"] == 1
    assert cursor_sum["likely_human_gated"] == 1
    assert cursor_sum["ui_ocr_c1_verdicts"] == {"MODAL_DETECTED": 1}
    assert cursor_sum["ui_ocr_c2_verdicts"] == {"HIDDEN_SYSTEM_AND_TRUNCATED": 1}
