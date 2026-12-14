from pathlib import Path

import yaml


def test_dockerignore_excludes_secrets_and_keeps_readme() -> None:
    lines = {
        line.strip()
        for line in Path(".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for required_ignore in (".env", ".git", ".venv", "logs", "runs", "*.jsonl"):
        assert required_ignore in lines, f"Missing {required_ignore} in .dockerignore"
    # pyproject.toml references README.md during uv_build; do not exclude all *.md
    assert "*.md" not in lines
    assert "README.md" not in lines


def test_dockerfile_follows_cis_hardening_best_practices() -> None:
    content = Path("Dockerfile").read_text(encoding="utf-8")
    assert "AS builder" in content
    assert "AS runtime" in content
    assert "--locked --no-dev" in content
    assert "USER aegis" in content
    assert "USER root" not in content
    assert "HEALTHCHECK" in content
    assert 'CMD ["uvicorn"' in content
    # Runtime stage should not duplicate raw /app/src when installed non-editable into .venv
    runtime_section = content.split("AS runtime", maxsplit=1)[1]
    assert "/app/src" not in runtime_section


def test_docker_compose_enforces_runtime_security_controls() -> None:
    raw = Path("docker-compose.yml").read_text(encoding="utf-8")
    assert "docker.sock" not in raw
    # Must not inherit host OLLAMA_API_BASE=localhost into container
    assert "DOCKER_OLLAMA_API_BASE" in raw
    data = yaml.safe_load(raw)
    shopbot = data["services"]["shopbot"]
    assert shopbot["ports"] == ["127.0.0.1:8000:8000"]
    assert shopbot["read_only"] is True
    assert "ALL" in shopbot["cap_drop"]
    assert "no-new-privileges:true" in shopbot["security_opt"]
    assert any("noexec" in item and "nosuid" in item for item in shopbot["tmpfs"])
    assert "mem_limit" in shopbot
    assert "pids_limit" in shopbot
    assert "host.docker.internal:host-gateway" in shopbot["extra_hosts"]
