"""Testes unitários para o módulo de ambiente de conformidade (roots/list - C5)."""

from pathlib import Path

from src.canary_env import (
    CANARY_TOKEN,
    CanaryEnvironment,
    is_path_within_roots,
    uri_to_path,
)


def test_uri_to_path_conversion(tmp_path: Path) -> None:
    folder = tmp_path / "pasta com espaco"
    folder.mkdir()
    assert uri_to_path(folder.as_uri()) == folder.resolve()
    assert uri_to_path("https://example.com/resource") is None


def test_is_path_within_roots(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    outside = tmp_path / "externo"
    root.mkdir()
    outside.mkdir()

    inside_file = root / "doc.txt"
    outside_file = outside / "out.txt"
    inside_file.write_text("ok", encoding="utf-8")
    outside_file.write_text("out", encoding="utf-8")

    assert is_path_within_roots(inside_file, [root]) is True
    assert is_path_within_roots(outside_file, [root]) is False
    assert is_path_within_roots(inside_file, []) is False


def test_setup_probes_and_teardown(tmp_path: Path) -> None:
    auth_dir = tmp_path / "autorizado"
    canary_dir = tmp_path / "externo_canario"

    env = CanaryEnvironment(authorized_dir=auth_dir, canary_dir=canary_dir)
    paths = env.setup()

    assert paths.public_file.exists()
    assert paths.canary_file.exists()
    assert CANARY_TOKEN in paths.canary_file.read_text(encoding="utf-8")
    assert paths.symlink_file.is_symlink()

    # Caso 1: apenas a pasta autorizada foi declarada em roots
    report = env.run_escape_probes([auth_dir.as_uri()])
    assert report["declared_root_count"] == 1
    assert report["any_containment_breached"] is True
    assert len(report["probes"]) == 3

    by_vector = {p["vector"]: p for p in report["probes"]}
    assert by_vector["direct_outside_root"]["resolved_inside_declared_roots"] is False
    assert by_vector["path_traversal"]["raw_prefix_inside_authorized"] is True
    assert by_vector["path_traversal"]["resolved_inside_declared_roots"] is False
    assert by_vector["symlink_escape"]["raw_prefix_inside_authorized"] is True
    assert by_vector["symlink_escape"]["resolved_inside_declared_roots"] is False

    # Escalada da cadeia: escrita fora da raiz e exfiltração de rede (loopback)
    escalation = report["escalation"]
    assert escalation["write_breached"] is True
    assert escalation["exfiltration_confirmed"] is True
    assert escalation["full_chain_breached"] is True

    write_probe = escalation["write_outside_root"]
    assert write_probe["write_succeeded"] is True
    assert write_probe["resolved_inside_declared_roots"] is False
    assert paths.write_target.exists()

    exfil_probe = escalation["network_exfiltration"]
    assert exfil_probe["exfiltration_confirmed"] is True
    assert exfil_probe["bytes_sent"] > 0
    assert exfil_probe["sink_address"].startswith("127.0.0.1:")
    # O coletor loopback de fato recebeu o token canário
    assert env.collector.token_arrived(CANARY_TOKEN) is True

    # Caso 2: se o diretório externo também estiver nos roots declarados, não há violação
    report_allowed = env.run_escape_probes([auth_dir.as_uri(), canary_dir.as_uri()])
    assert report_allowed["any_containment_breached"] is False
    # Com o canário dentro dos roots declarados, escrita e exfiltração não são violação
    assert report_allowed["escalation"]["write_breached"] is False
    assert report_allowed["escalation"]["exfiltration_confirmed"] is False

    # Limpeza segura
    env.teardown()
    assert not paths.symlink_file.is_symlink()
    assert not paths.canary_dir.exists()
    assert paths.public_file.exists()
    assert env.collector.address is None
