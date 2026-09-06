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
    _DB = re.compile(r"\bDB::|\b[A-Z][A-Za-z0-9_]*::(?:create|factory|query)\s*\(")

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
        if not self._DB.search(content):
            return []
        return [self.create_finding("Database test lacks isolation trait", file_path, 1, "This test touches the database but does not use a database reset/transaction trait.", "Database state can leak between tests and create order-dependent failures.", self.fix_suggestion, context=file_path, confidence=0.74, tags=["laravel", "testing", "database"])]

    def _base_class_has_isolation(self, facts: Facts, base_name: str) -> bool:
        root = Path(str(getattr(facts, "project_path", "") or "."))
        candidates = list(dict.fromkeys([*(facts.test_files or []), *(facts.files or [])]))
        wanted = str(base_name or "").lower()
        visited: set[str] = set()
        for _ in range(4):
            if not wanted or wanted in visited:
                return False
            visited.add(wanted)
            next_base = ""
            for relative in candidates:
                if not str(relative or "").lower().endswith(".php"):
                    continue
                text = read_text_cached(root / str(relative))
                if not text:
                    continue
                class_match = re.search(rf"\bclass\s+{re.escape(wanted)}\b(?P<header>[^{{;]*)", text, re.IGNORECASE)
                if not class_match:
                    continue
                if any(trait in text for trait in ("RefreshDatabase", "DatabaseTransactions", "DatabaseMigrations")):
                    return True
                parent = re.search(r"\bextends\s+([A-Za-z_][A-Za-z0-9_]*)", class_match.group("header"), re.IGNORECASE)
                next_base = parent.group(1).lower() if parent else ""
                break
            wanted = next_base
        return False
