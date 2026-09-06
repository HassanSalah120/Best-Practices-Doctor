from pathlib import Path
from types import SimpleNamespace

from rules.react.typescript_type_check import TypeScriptTypeCheckRule


def test_typescript_check_never_uses_npx_or_downloads_missing_compiler(
    tmp_path: Path,
    monkeypatch,
) -> None:
    (tmp_path / "tsconfig.json").write_text("{}", encoding="utf-8")
    called = False

    def unexpected_run(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("A missing local compiler must not start a process")

    monkeypatch.setattr("rules.react.typescript_type_check.shutil.which", lambda _name: None)
    monkeypatch.setattr("rules.react.typescript_type_check.subprocess.run", unexpected_run)

    findings = TypeScriptTypeCheckRule().analyze(SimpleNamespace(project_path=tmp_path))

    assert findings == []
    assert called is False


def test_typescript_check_uses_read_only_local_compiler(
    tmp_path: Path,
    monkeypatch,
) -> None:
    (tmp_path / "tsconfig.json").write_text("{}", encoding="utf-8")
    compiler = tmp_path / "node_modules" / "typescript" / "bin" / "tsc"
    compiler.parent.mkdir(parents=True)
    compiler.write_text("// test compiler marker", encoding="utf-8")
    captured: dict[str, object] = {}

    class Result:
        stdout = "src/App.tsx(4,2): error TS2322: Type 'string' is not assignable.\n"
        stderr = ""
        returncode = 2

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return Result()

    monkeypatch.setattr(
        "rules.react.typescript_type_check.shutil.which",
        lambda name: "node-test" if name == "node" else None,
    )
    monkeypatch.setattr("rules.react.typescript_type_check.subprocess.run", fake_run)

    findings = TypeScriptTypeCheckRule().analyze(SimpleNamespace(project_path=tmp_path))

    assert len(findings) == 1
    assert findings[0].file == "src/App.tsx"
    command = captured["command"]
    assert command[:2] == ["node-test", str(compiler)]
    assert "--noEmit" in command
    assert ["--incremental", "false"] == command[-2:]
    assert captured["kwargs"]["check"] is False
