from __future__ import annotations

import re
import fnmatch
from pathlib import Path

from core.project_inventory import discover_project_files, inventory_paths
from core.source_store import read_text_cached
from core.source_masking import mask_comments
from schemas.facts import Facts


def project_root(facts: Facts) -> Path:
    cached = getattr(facts, "_cached_project_root_path", None)
    if cached is not None:
        return cached
    p = Path(getattr(facts, "project_path", "") or ".").resolve()
    try:
        object.__setattr__(facts, "_cached_project_root_path", p)
    except Exception:
        try:
            facts._cached_project_root_path = p
        except Exception:
            pass
    return p


def read_project_file(facts: Facts, relative_path: str) -> str:
    return read_text_cached(project_root(facts) / relative_path)


def project_file_exists(facts: Facts, relative_path: str) -> bool:
    return (project_root(facts) / relative_path).exists()


def line_for_key(content: str, key: str) -> int:
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*=", re.IGNORECASE | re.MULTILINE)
    match = pattern.search(content or "")
    if not match:
        return 1
    return (content or "").count("\n", 0, match.start()) + 1


def parse_env_keys(content: str) -> set[str]:
    keys: set[str] = set()
    for line in (content or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key = stripped.split("=", 1)[0].strip()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
            keys.add(key)
    return keys


def env_value(content: str, key: str) -> str | None:
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*=\s*(?P<value>.*?)\s*$", re.IGNORECASE | re.MULTILINE)
    match = pattern.search(content or "")
    if not match:
        return None
    return str(match.group("value") or "").strip().strip("'\"").lower()


def iter_project_files(facts: Facts, pattern: str) -> list[Path]:
    root = project_root(facts)
    known = [
        path
        for path in repository_paths(facts)
        if fnmatch.fnmatch(path.name, pattern) or fnmatch.fnmatch(rel_path(facts, path), pattern)
    ]
    if known:
        return known

    # Unsupported auxiliary types (for example Supervisor ``*.conf`` files)
    # are absent from Facts.files. Use the shared pruned inventory as a bounded
    # fallback instead of recursively traversing vendor/generated directories.
    return [
        path
        for relative, path in inventory_paths(root, discover_project_files(root))
        if fnmatch.fnmatch(path.name, pattern) or fnmatch.fnmatch(relative, pattern)
    ]


def read_path(path: Path) -> str:
    return read_text_cached(path)


def repository_paths(facts: Facts) -> list[Path]:
    """Return scanner-known repository paths without rediscovering the tree."""
    cached = getattr(facts, "_cached_repo_paths", None)
    if cached is not None:
        return cached
    root = project_root(facts)
    paths: list[Path] = []
    seen: set[str] = set()
    for raw in [*(getattr(facts, "files", []) or []), *(getattr(facts, "test_files", []) or [])]:
        rel = str(raw or "").replace("\\", "/").strip("/")
        if not rel or any(part in {"vendor", "node_modules", ".git"} for part in rel.split("/")):
            continue
        if rel in seen or rel.startswith("../") or "/../" in rel:
            continue
        seen.add(rel)
        paths.append(root / rel)
    try:
        object.__setattr__(facts, "_cached_repo_paths", paths)
    except Exception:
        try:
            facts._cached_repo_paths = paths
        except Exception:
            pass
    return paths


def production_config_files(facts: Facts) -> list[Path]:
    """Find files that explicitly describe production/deployment runtime state."""
    cached = getattr(facts, "_cached_prod_config_files", None)
    if cached is not None:
        return cached
    root = project_root(facts)
    explicit = (
        ".env.production", ".env.prod", "docker-compose.prod.yml", "docker-compose.production.yml",
        "Procfile", "app.yaml", "render.yaml", "railway.json", "fly.toml",
    )
    candidates: list[Path] = [root / relative for relative in explicit if (root / relative).is_file()]
    for raw in [*(getattr(facts, "files", []) or []), *(getattr(facts, "test_files", []) or [])]:
        rel = str(raw or "").replace("\\", "/").strip("/")
        if not rel or any(part in {"vendor", "node_modules", ".git"} for part in rel.split("/")):
            continue
        rel_low = rel.lower()
        name = Path(rel).name.lower()
        if rel_low in {".env.production", ".env.prod", "docker-compose.prod.yml", "docker-compose.production.yml"}:
            candidates.append(root / rel)
            continue
        if name in {"procfile", "app.yaml", "render.yaml", "railway.json", "fly.toml"}:
            candidates.append(root / rel)
            continue
        if any(part in rel_low for part in ("deploy/", "deployment/", "k8s/", "kubernetes/", ".platform/")):
            candidates.append(root / rel)
            continue
        if ".github/workflows/" in rel_low:
            text = read_path(root / rel)
            if re.search(r"\b(?:deploy|deployment|production|environment\s*:\s*prod)\b", text, re.IGNORECASE):
                candidates.append(root / rel)
    res = list(dict.fromkeys(candidates))
    try:
        object.__setattr__(facts, "_cached_prod_config_files", res)
    except Exception:
        try:
            facts._cached_prod_config_files = res
        except Exception:
            pass
    return res


def production_deployment_signals(facts: Facts) -> set[str]:
    cached = getattr(facts, "_cached_prod_deploy_signals", None)
    if cached is not None:
        return cached
    signals: set[str] = set()
    for path in production_config_files(facts):
        rel = rel_path(facts, path)
        signals.add(f"production_config={rel}")
    try:
        object.__setattr__(facts, "_cached_prod_deploy_signals", signals)
    except Exception:
        try:
            facts._cached_prod_deploy_signals = signals
        except Exception:
            pass
    return signals


_PHP_ENV_CALL = re.compile(
    r"\benv\(\s*['\"](?P<key>[A-Z][A-Z0-9_]*)['\"]\s*(?:,\s*(?P<default>[^)]+))?\)",
    re.IGNORECASE,
)
_JS_ENV_CALL = re.compile(
    r"(?:process\.env\.|import\.meta\.env\.)(?P<key>[A-Z][A-Z0-9_]*)\b",
    re.IGNORECASE,
)

_CONFIG_OPTION_ASSIGNMENT = re.compile(
    r"['\"](?P<option>[A-Za-z_][A-Za-z0-9_]*)['\"]\s*=>\s*$",
    re.IGNORECASE,
)

# These are configuration slots, not application-specific environment names.
# Their absence means "do not override the selected driver/transport". Matching
# the slot keeps the analysis useful for packages and renamed environment keys
# without maintaining a brittle Laravel starter-kit key allowlist.
_OPTIONAL_CONFIG_SLOTS = {
    "channel",
    "connection",
    "endpoint",
    "formatter",
    "lock_connection",
    "lock_table",
    "persistent_id",
    "socket",
    "store",
    "suffix",
    "unix_socket",
    "url",
    "username",
}

_REQUIRED_CONFIG_SIGNAL = re.compile(
    r"(?:^|_)(?:api_?)?(?:key|secret|token|credential|private_key|password)(?:$|_)",
    re.IGNORECASE,
)


def _named_array_ranges(text: str) -> list[tuple[str, int, int, int | None]]:
    """Return named PHP array ranges and their nearest named parent."""
    raw: list[tuple[str, int, int]] = []
    for match in re.finditer(r"['\"](?P<name>[A-Za-z_][A-Za-z0-9_-]*)['\"]\s*=>\s*\[", text):
        opening = text.find("[", match.start(), match.end())
        if opening < 0:
            continue
        depth = 0
        closing = -1
        for index in range(opening, len(text)):
            if text[index] == "[":
                depth += 1
            elif text[index] == "]":
                depth -= 1
                if depth == 0:
                    closing = index
                    break
        if closing >= 0:
            raw.append((match.group("name").lower(), opening, closing))

    ranges: list[tuple[str, int, int, int | None]] = []
    for index, (name, opening, closing) in enumerate(raw):
        parents = [
            (candidate_close - candidate_open, candidate_index)
            for candidate_index, (_, candidate_open, candidate_close) in enumerate(raw)
            if candidate_open < opening < closing < candidate_close
        ]
        parent = min(parents)[1] if parents else None
        ranges.append((name, opening, closing, parent))
    return ranges


def _active_example_values(facts: Facts) -> set[str]:
    content = read_project_file(facts, ".env.example")
    values: set[str] = set()
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        value = stripped.split("=", 1)[1].strip().strip("'\"").lower()
        if (
            value
            and value not in {"true", "false", "null", "production", "local"}
            and not value.isdigit()
            and "://" not in value
            and "${" not in value
        ):
            values.add(value)
    return values


def _inactive_config_sections(config_texts: list[str], active_values: set[str]) -> set[str]:
    inactive: set[str] = set()
    for text in config_texts:
        ranges = _named_array_ranges(text)
        children: dict[int, set[str]] = {}
        for name, _, _, parent in ranges:
            if parent is not None:
                children.setdefault(parent, set()).add(name)
        for names in children.values():
            if names & active_values:
                inactive.update(names - active_values)
    return inactive - active_values


def _php_env_call_is_required(
    text: str,
    match: re.Match[str],
    *,
    is_config_file: bool = False,
    inactive_sections: set[str] | None = None,
    array_ranges: list[tuple[str, int, int, int | None]] | None = None,
) -> bool:
    """Distinguish required deploy input from explicit/semantic defaults."""
    # `env('KEY')` and `env('KEY', null)` have different contracts: the latter
    # explicitly says the application is valid without the value.
    if match.group("default") is not None:
        return False

    if inactive_sections:
        containing = {
            name
            for name, opening, closing, _ in (array_ranges or _named_array_ranges(text))
            if opening <= match.start() <= closing
        }
        if containing & inactive_sections:
            return False

    line_start = text.rfind("\n", 0, match.start()) + 1
    assignment_prefix = text[line_start : match.start()]
    option_match = _CONFIG_OPTION_ASSIGNMENT.search(assignment_prefix)
    if option_match and option_match.group("option").lower() in _OPTIONAL_CONFIG_SLOTS:
        return False
    if is_config_file:
        option = option_match.group("option") if option_match else ""
        key = str(match.group("key") or "")
        # A nullable config value is not automatically a deployment contract.
        # Emit only for high-confidence secret/credential slots; other config
        # values need an explicit default or a consumer-side required guard.
        return bool(_REQUIRED_CONFIG_SIGNAL.search(option) or _REQUIRED_CONFIG_SIGNAL.search(key))
    return True


def required_env_keys(facts: Facts) -> set[str]:
    """Infer repository-required env keys from code, not a developer's private .env."""
    cached = getattr(facts, "_cached_required_env_keys", None)
    if cached is not None:
        return cached
    required: set[str] = set()
    paths = repository_paths(facts)
    php_sources: dict[Path, str] = {}
    for path in paths:
        if path.suffix.lower() == ".php":
            raw = read_path(path)
            rel = rel_path(facts, path).lower().strip("/")
            if "env(" in raw.lower() or "/config/" in f"/{rel}/":
                php_sources[path] = mask_comments(raw)
    config_texts = [
        text
        for path, text in php_sources.items()
        if "/config/" in f"/{rel_path(facts, path).lower().strip('/')}/"
    ]
    inactive_sections = _inactive_config_sections(config_texts, _active_example_values(facts))

    for path in paths:
        suffix = path.suffix.lower()
        if suffix not in {".php", ".js", ".jsx", ".ts", ".tsx"}:
            continue
        if suffix == ".php":
            text = php_sources.get(path)
            if not text:
                continue
        else:
            text = read_path(path)
            if "env." not in text.lower():
                continue

        relative = rel_path(facts, path).lower().strip("/")
        is_config_file = "/config/" in f"/{relative}/"
        array_ranges = _named_array_ranges(text) if is_config_file else []
        for match in _PHP_ENV_CALL.finditer(text):
            if _php_env_call_is_required(
                text,
                match,
                is_config_file=is_config_file,
                inactive_sections=inactive_sections,
                array_ranges=array_ranges,
            ):
                required.add(match.group("key").upper())
        for match in _JS_ENV_CALL.finditer(text):
            key = match.group("key").upper()
            # Vite exposes these built-ins without requiring declarations in
            # the application's .env.example contract.
            if key not in {"NODE_ENV", "BASE_URL", "MODE", "DEV", "PROD", "SSR"}:
                required.add(key)

    try:
        object.__setattr__(facts, "_cached_required_env_keys", required)
    except Exception:
        try:
            facts._cached_required_env_keys = required
        except Exception:
            pass
    return required


def rel_path(facts: Facts, path: Path) -> str:
    root = project_root(facts)
    try:
        return path.relative_to(root).as_posix()
    except Exception:
        try:
            return path.resolve().relative_to(root).as_posix()
        except Exception:
            return path.as_posix()


def is_laravel_project(facts: Facts) -> bool:
    root = project_root(facts)
    detected_type = str(getattr(facts, "framework_project_type", "") or "").lower()
    if detected_type.startswith("laravel"):
        return True
    composer = read_project_file(facts, "composer.json").lower()
    if "laravel/framework" in composer or "illuminate/foundation" in composer:
        return True
    if (root / "artisan").exists():
        return True
    return False
