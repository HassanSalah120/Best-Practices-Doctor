"""Repository-wide CI quality-gate coverage rule."""

from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics

from ._helpers import read_path, rel_path, repository_paths


class CiCdHardeningMissingRule(Rule):
    id = "ci-cd-hardening-missing"
    name = "CI Quality Gate Coverage Missing"
    description = "Detects repository-wide CI pipelines that deploy without tests, quality checks, or dependency scanning"
    category = Category.OPERATIONS
    default_severity = Severity.MEDIUM
    default_classification = FindingClassification.RISK
    type = "ast"
    severity_weight = 4
    confidence = "medium"
    fix_suggestion = "Add the missing gate category to any workflow in the pipeline; equivalent tools are accepted."
    examples = {}
    priority = 2
    group = "DevOps"
    applies_to = ["global"]
    references = []
    related_rules = ["tests-missing"]
    false_positive_notes = "The rule aggregates all repository-visible workflows and accepts common equivalent tools; externally enforced organization policies remain invisible."
    detection_type = "cross-file"
    analysis_cost = "medium"
    auto_fixable = False
    tags = {"domain": "general", "type": "quality", "concern": "ci-cd-gates"}

    _CI_PATH = re.compile(r"(?:^|/)(?:\.github/workflows/|\.gitlab-ci|jenkinsfile$|azure-pipelines|\.circleci/)", re.IGNORECASE)
    _DEPLOY = re.compile(r"\b(?:deploy|deployment|production|kubectl|helm|serverless|wrangler\s+deploy|flyctl\s+deploy)\b", re.IGNORECASE)
    _GATES: dict[str, re.Pattern[str]] = {
        "tests": re.compile(
            r"\b(?:phpunit|pest|jest|vitest|playwright|cypress|pytest|go\s+test|npm\s+(?:run\s+)?test|pnpm\s+(?:run\s+)?test|yarn\s+test)\b",
            re.IGNORECASE,
        ),
        "quality": re.compile(
            r"\b(?:phpstan|psalm|pint|php-cs-fixer|rector|eslint|biome|stylelint|tsc|typecheck|lint|ruff|mypy|semgrep|sonar)\b",
            re.IGNORECASE,
        ),
        "dependency_security": re.compile(
            r"\b(?:composer\s+audit|npm\s+audit|pnpm\s+audit|yarn\s+(?:npm\s+)?audit|snyk|trivy|osv-scanner|dependency-check|dependabot)\b",
            re.IGNORECASE,
        ),
    }

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        workflows: list[tuple[str, str]] = []
        for path in repository_paths(facts):
            relative = rel_path(facts, path)
            if self._CI_PATH.search(relative.replace("\\", "/")):
                workflows.append((relative, read_path(path)))
        if not workflows:
            return []

        combined = "\n".join(text for _path, text in workflows)
        found = {gate for gate, pattern in self._GATES.items() if pattern.search(combined)}
        missing = sorted(set(self._GATES) - found)
        deploys = bool(self._DEPLOY.search(combined))

        # Do not prescribe a particular CI stack for non-deploying pipelines. A
        # deployment without tests is the strongest repository-visible signal.
        if not deploys or "tests" not in missing:
            return []
        if len(missing) < int(self.get_threshold("min_missing_gate_categories", 2) or 2):
            return []

        anchor = workflows[0][0]
        labels = {
            "tests": "automated tests",
            "quality": "lint/static analysis",
            "dependency_security": "dependency vulnerability scanning",
        }
        missing_labels = [labels[item] for item in missing]
        return [
            self.create_finding(
                title="Deploying CI pipeline lacks core verification gates",
                context="project:ci-pipeline",
                file=anchor,
                line_start=1,
                description=f"Across {len(workflows)} CI workflow file(s), deployment steps are visible but these gate categories are absent: {', '.join(missing_labels)}.",
                why_it_matters="A repository-visible deployment can publish changes without proving tests pass or applying another core verification layer.",
                suggested_fix=self.fix_suggestion,
                confidence=0.84,
                tags=["devops", "ci", "quality_gate"],
                evidence_signals=[
                    f"ci_files={len(workflows)}",
                    "deployment_step=true",
                    f"gate_categories_found={','.join(sorted(found)) or 'none'}",
                    f"gate_categories_missing={','.join(missing)}",
                ],
                metadata={"workflow_files": [path for path, _text in workflows], "missing_gate_categories": missing},
            ),
        ]
