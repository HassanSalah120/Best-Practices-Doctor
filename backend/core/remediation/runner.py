"""Bounded verification runner for remediation runs."""

from __future__ import annotations

import asyncio
import os
import shlex
import sys
from datetime import UTC, datetime
from pathlib import Path

from core.verification_helper import infer_verification_commands

from .models import VerificationResult

MAX_OUTPUT_CHARS = 2000
_ALLOWED_EXECUTABLES = {
    "bpdoctor",
    "bpdoctor.exe",
    "bun",
    "composer",
    "echo",
    "mypy",
    "node",
    "npm",
    "npm.cmd",
    "npx",
    "npx.cmd",
    "php",
    "pnpm",
    "pytest",
    "pytest.exe",
    "python",
    "python.exe",
    "python3",
    "ruff",
    "yarn",
}
_MUTATING_ARGUMENTS = {
    "--force",
    "add",
    "deploy",
    "destroy",
    "down",
    "install",
    "migrate",
    "migrate:fresh",
    "migrate:refresh",
    "migrate:reset",
    "publish",
    "remove",
    "rollback",
    "storage:link",
    "uninstall",
    "update",
    "up",
}


async def run_verification(
    commands: list[str],
    cwd: Path,
    timeout_seconds: int = 120,
    *,
    command_context: dict[str, dict[str, list[str]]] | None = None,
) -> list[VerificationResult]:
    root = Path(cwd).expanduser().resolve()
    results: list[VerificationResult] = []
    for command in commands:
        started = datetime.now(UTC)
        context = (command_context or {}).get(command, {})
        task_ids = sorted({str(value) for value in context.get("task_ids", []) if str(value)})
        scope_files = sorted({str(value) for value in context.get("scope_files", []) if str(value)})
        allowed, reason, argv = classify_verification_command(command, root)
        if not allowed:
            results.append(
                _result(
                    command=command,
                    cwd=root,
                    started=started,
                    exit_code=None,
                    stderr=f"Blocked by verification policy: {reason}",
                    command_not_found=reason.startswith("executable is not"),
                    policy_allowed=False,
                    policy_reason=reason,
                    task_ids=task_ids,
                    scope_files=scope_files,
                ),
            )
            continue

        if argv and _executable_name(argv[0]) == "echo":
            results.append(
                _result(
                    command=command,
                    cwd=root,
                    started=started,
                    exit_code=0,
                    stdout=" ".join(argv[1:]),
                    task_ids=task_ids,
                    scope_files=scope_files,
                ),
            )
            continue

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                cwd=str(root),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
                out = stdout.decode("utf-8", errors="replace")
                err = stderr.decode("utf-8", errors="replace")
                results.append(
                    _result(
                        command=command,
                        cwd=root,
                        started=started,
                        exit_code=proc.returncode,
                        stdout=out,
                        stderr=err,
                        command_not_found=_looks_command_not_found(proc.returncode, err),
                        task_ids=task_ids,
                        scope_files=scope_files,
                    ),
                )
            except TimeoutError:
                proc.kill()
                await proc.communicate()
                results.append(
                    _result(
                        command=command,
                        cwd=root,
                        started=started,
                        exit_code=None,
                        stderr="Timed out",
                        timed_out=True,
                        task_ids=task_ids,
                        scope_files=scope_files,
                    ),
                )
        except (FileNotFoundError, PermissionError, OSError) as exc:
            results.append(
                _result(
                    command=command,
                    cwd=root,
                    started=started,
                    exit_code=None,
                    stderr=f"Command unavailable: {type(exc).__name__}",
                    command_not_found=True,
                    task_ids=task_ids,
                    scope_files=scope_files,
                ),
            )
    return results


def classify_verification_command(command: str, cwd: Path) -> tuple[bool, str, list[str]]:
    """Parse and classify one generated verification command without a shell."""

    if not Path(cwd).is_dir():
        return False, "project working directory does not exist", []
    raw = str(command or "").strip()
    if not raw:
        return False, "empty command", []
    if _has_unquoted_shell_operator(raw):
        return False, "shell chaining, redirection, and pipelines are not allowed", []
    try:
        argv = [_strip_wrapping_quotes(item) for item in shlex.split(raw, posix=os.name != "nt")]
    except ValueError:
        return False, "command could not be parsed safely", []
    if not argv:
        return False, "empty command", []

    executable = _executable_name(argv[0])
    if executable not in _ALLOWED_EXECUTABLES and Path(argv[0]).resolve() != Path(sys.executable).resolve():
        return False, f"executable is not in the verification allowlist: {executable}", argv

    arguments = [str(value).strip().lower() for value in argv[1:]]
    if executable in {"npx", "npx.cmd"} and "--no-install" not in arguments:
        return False, "npx must use --no-install so verification cannot download packages", argv
    if executable in {"npm", "npm.cmd", "pnpm", "yarn", "bun"}:
        first = arguments[0] if arguments else ""
        if first not in {"run", "test"}:
            return False, f"{executable} verification only permits run/test scripts", argv
    if executable == "composer":
        first = arguments[0] if arguments else ""
        if first not in {"test", "run", "validate", "check-platform-reqs"}:
            return False, "composer verification only permits test/run/validate/check-platform-reqs", argv
    if executable == "php" and arguments[:1] == ["artisan"]:
        artisan_command = arguments[1] if len(arguments) > 1 else ""
        if artisan_command and artisan_command != "test":
            return False, f"artisan command is not verification-only: {artisan_command}", argv
    if any(argument in _MUTATING_ARGUMENTS for argument in arguments):
        return False, "command contains a mutating or deployment argument", argv

    return True, "", argv


def _result(
    *,
    command: str,
    cwd: Path,
    started: datetime,
    exit_code: int | None,
    stdout: str = "",
    stderr: str = "",
    timed_out: bool = False,
    command_not_found: bool = False,
    policy_allowed: bool = True,
    policy_reason: str = "",
    task_ids: list[str] | None = None,
    scope_files: list[str] | None = None,
) -> VerificationResult:
    return VerificationResult(
        command=command,
        cwd=str(cwd),
        started_at=started,
        completed_at=datetime.now(UTC),
        exit_code=exit_code,
        stdout_truncated=_truncate(stdout),
        stderr_truncated=_truncate(stderr),
        timed_out=timed_out,
        command_not_found=command_not_found,
        policy_allowed=policy_allowed,
        policy_reason=policy_reason,
        task_ids=list(task_ids or []),
        scope_files=list(scope_files or []),
    )


def _has_unquoted_shell_operator(command: str) -> bool:
    quote = ""
    escaped = False
    for char in command:
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote != "'":
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in {"'", '"'}:
            quote = char
            continue
        if char in {";", "|", "&", ">", "<"}:
            return True
    return False


def _strip_wrapping_quotes(value: str) -> str:
    text = str(value or "")
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {"'", '"'}:
        return text[1:-1]
    return text


def _executable_name(value: str) -> str:
    return Path(str(value or "").replace("\\", "/")).name.lower()


def _truncate(text: str) -> str:
    value = str(text or "")
    if len(value) <= MAX_OUTPUT_CHARS:
        return value
    return value[:MAX_OUTPUT_CHARS]


def _looks_command_not_found(exit_code: int | None, stderr: str) -> bool:
    if exit_code in {127, 9009}:
        return True
    low = str(stderr or "").lower()
    markers = ["not recognized", "command not found", "is not recognized", "not found"]
    return any(marker in low for marker in markers)


__all__ = ["classify_verification_command", "infer_verification_commands", "run_verification"]
