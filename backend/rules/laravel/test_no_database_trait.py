"""Database test isolation trait rule."""
from __future__ import annotations

import re
from pathlib import Path

from core.source_store import read_text_cached
from core.test_detection import is_test_like_path
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class TestNoDatabaseTraitRule(Rule):
    __test__ = False
    id = "test-no-database-trait"
    name = "Test Missing Database Isolation Trait"
    description = "Detects database-touching tests without RefreshDatabase or transaction traits"
    category = Category.DATA_INTEGRITY
    default_severity = Severity.MEDIUM
    type = "regex"
    include_test_files = True
    severity_weight = 8
    confidence = "medium"
    fix_suggestion = "Add use RefreshDatabase or use DatabaseTransactions to prevent test pollution between runs."
    examples = {"bad": "class UserTest extends TestCase { public function test_create() { User::create([...]); } }", "good": "class UserTest extends TestCase { use RefreshDatabase; ... }"}
    priority = 2
    group = "Testing"
    applies_to = ["test"]
    references = []
    related_rules = ["tests-missing", "missing-model-factory"]
    false_positive_notes = "Tests using DatabaseMigrations are skipped because they already reset database state."
    detection_type = "regex"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "testing", "concern": "database-isolation"}
    _NON_DB_CLASSES = {"Request", "Response", "Carbon", "Date", "DateTime", "DateTimeImmutable", "Collection", "Http", "Str", "Arr", "File"}

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        normalized_tests = {str(path or "").replace("\\", "/").lower() for path in (facts.test_files or [])}
        norm = file_path.replace("\\", "/").lower()
        if not is_test_like_path(file_path) and norm not in normalized_tests:
            return []
        extends = re.search(r"\bextends\s+(?P<base>[A-Za-z_][A-Za-z0-9_]*)", content or "")
        if not extends or not extends.group("base").lower().endswith("testcase"):
            return []
        if any(trait in content for trait in ["RefreshDatabase", "DatabaseTransactions", "DatabaseMigrations"]):
            return []
        if self._base_class_has_isolation(facts, extends.group("base")):
            return []
        if not self._touches_database(content):
            return []
        return [self.create_finding("Database test lacks isolation trait", file_path, 1, "This test touches the database but does not use a database reset/transaction trait.", "Database state can leak between tests and create order-dependent failures.", self.fix_suggestion, context=file_path, confidence=0.74, tags=["laravel", "testing", "database"])]

    def _touches_database(self, content: str) -> bool:
        # Check DB:: calls excluding Mockery facade mocks
        for match in re.finditer(r"\bDB::(?P<method>[A-Za-z0-9_]+)", content):
            method = match.group("method")
            if method not in ("shouldReceive", "spy", "fake", "getFacadeRoot", "getFacadeAccessor"):
                return True

        # Check Model::create(...) excluding non-DB classes
        for match in re.finditer(r"\b(?P<cls>[A-Z][A-Za-z0-9_]*)::create\s*\(", content):
            if match.group("cls") not in self._NON_DB_CLASSES:
                return True

        # Check Model::query()->
        for match in re.finditer(r"\b(?P<cls>[A-Z][A-Za-z0-9_]*)::query\s*\(", content):
            if match.group("cls") not in self._NON_DB_CLASSES:
                return True

        # Check Model::factory()->create(...) (in-memory factory->make() does not touch DB)
        for match in re.finditer(r"\b(?P<cls>[A-Z][A-Za-z0-9_]*)::factory\s*\(", content):
            if match.group("cls") in self._NON_DB_CLASSES:
                continue
            tail = content[match.start():match.start() + 250]
            if re.search(r"->\s*create(?:Quietly)?\s*\(", tail):
                return True

        # Check direct model persistence operations
        clean = re.sub(r"(?:shouldReceive|expects)\s*\(\s*['\"][A-Za-z0-9_]+['\"]\s*\)", "", content)
        if re.search(r"\$[a-zA-Z_][a-zA-Z0-9_]*->\s*(?:save|saveOrFail|delete)\s*\(", clean):
            return True

        return False

    def _base_class_has_isolation(self, facts: Facts, base_name: str) -> bool:
        cache = getattr(facts, "_cached_base_isolation", None)
        if cache is None:
            cache = {}
            try:
                object.__setattr__(facts, "_cached_base_isolation", cache)
            except Exception:
                try:
                    facts._cached_base_isolation = cache
                except Exception:
                    pass

        wanted = str(base_name or "").lower()
        if not wanted:
            return False
        if wanted in cache:
            return cache[wanted]

        classes_by_name = getattr(facts, "_classes_by_lower_name", None)
        if classes_by_name is None:
            classes_by_name = {cls.name.lower(): cls for cls in (getattr(facts, "classes", []) or [])}
            try:
                object.__setattr__(facts, "_classes_by_lower_name", classes_by_name)
            except Exception:
                pass

        root = Path(str(getattr(facts, "project_path", "") or "."))
        visited: set[str] = set()
        current = wanted
        has_isolation = False

        for _ in range(4):
            if not current or current in visited:
                break
            visited.add(current)

            cls_info = classes_by_name.get(current)
            if cls_info:
                if any(t in cls_info.traits for t in ("RefreshDatabase", "DatabaseTransactions", "DatabaseMigrations")):
                    has_isolation = True
                    break
                current = str(cls_info.extends or "").split("\\")[-1].lower()
                continue

            found_file = False
            for rel in [*(facts.test_files or []), *(facts.files or [])]:
                rel_str = str(rel or "")
                if not rel_str.lower().endswith(f"{current}.php"):
                    continue
                text = read_text_cached(root / rel_str)
                if not text:
                    continue
                class_match = re.search(rf"\bclass\s+{re.escape(current)}\b(?P<header>[^{{;]*)", text, re.IGNORECASE)
                if not class_match:
                    continue
                if any(trait in text for trait in ("RefreshDatabase", "DatabaseTransactions", "DatabaseMigrations")):
                    has_isolation = True
                    found_file = True
                    break
                parent = re.search(r"\bextends\s+([A-Za-z_][A-Za-z0-9_]*)", class_match.group("header"), re.IGNORECASE)
                current = parent.group(1).lower() if parent else ""
                found_file = True
                break
            if not found_file or has_isolation:
                break

        cache[wanted] = has_isolation
        return has_isolation
