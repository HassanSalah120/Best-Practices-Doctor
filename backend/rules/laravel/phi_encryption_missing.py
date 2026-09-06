"""Context-gated review of application-layer encryption for sensitive health fields."""
from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class PhiEncryptionMissingRule(Rule):
    id = "phi-encryption-missing"
    name = "Sensitive Health Field Encryption Review"
    description = "Reviews high-sensitivity health fields when the project is explicitly classified as healthcare"
    category = Category.SECURITY
    default_severity = Severity.MEDIUM
    default_classification = FindingClassification.ADVISORY
    type = "regex"
    regex_file_extensions = [".php"]
    severity_weight = 3
    confidence = "medium"
    fix_suggestion = "Verify the documented at-rest protection for this field. Use an encrypted/custom cast only when application-layer encryption is the chosen design."
    examples = {}
    priority = 2
    group = "Sensitive Data"
    applies_to = ["model"]
    references = ["OWASP Cryptographic Storage Cheat Sheet"]
    related_rules = []
    false_positive_notes = "This is never a compliance verdict. Database encryption, tokenization, custom casts, accessors, and external vault storage may satisfy the design."
    detection_type = "regex"
    analysis_cost = "medium"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "security", "concern": "phi-encryption"}

    _HIGH_SENSITIVITY = re.compile(r"^(?:ssn|social_security(?:_number)?|medical_record(?:_number)?|mrn|diagnos(?:is|es)|clinical_note|progress_note|physician_note|lab_result|prescription|national_id|passport_id)$", re.IGNORECASE)
    _CASTS_BLOCK = re.compile(r"(?:protected\s+)?\$casts\s*=\s*\[(?P<body>.*?)\];", re.DOTALL)
    _CAST_ENTRY = re.compile(r"['\"](?P<field>\w+)['\"]\s*=>\s*(?P<cast>[^,\n]+)", re.IGNORECASE)
    _PROTECTED_CAST = re.compile(r"encrypt|cipher|vault|token", re.IGNORECASE)

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        if not self._healthcare_context(facts):
            return []
        normalized = file_path.replace("\\", "/").lower()
        known_models = {str(model.file_path or "").replace("\\", "/").lower() for model in (facts.models or [])}
        if normalized not in known_models or "/tests/" in f"/{normalized}":
            return []
        block = self._CASTS_BLOCK.search(content)
        if not block:
            return []
        exposed: list[str] = []
        for entry in self._CAST_ENTRY.finditer(block.group("body")):
            field = entry.group("field")
            cast = entry.group("cast")
            if self._HIGH_SENSITIVITY.match(field) and not self._PROTECTED_CAST.search(cast):
                accessor = re.compile(rf"\b(?:get|set){re.sub(r'(^|_)([a-z])', lambda m: m.group(2).upper(), field)}Attribute\s*\(", re.IGNORECASE)
                if not accessor.search(content):
                    exposed.append(field)
        if not exposed:
            return []
        return [self.create_finding(
            title="High-sensitivity health fields need an at-rest protection review",
            context=f"{file_path}:{','.join(exposed)}",
            file=file_path,
            line_start=content.count("\n", 0, block.start()) + 1,
            description=f"Healthcare context is explicit and these high-sensitivity fields use no locally visible protected cast/accessor: {', '.join(exposed)}.",
            why_it_matters="The scanner cannot see database TDE, tokenization, external vaults, or operational controls, so this requires verification rather than an automatic compliance conclusion.",
            suggested_fix=self.fix_suggestion,
            confidence=0.76,
            tags=["laravel", "security", "health-data", "encryption-review"],
            evidence_signals=["healthcare_context=true", f"sensitive_fields={','.join(exposed)}", "application_protection_signal=false", "compliance_verdict=false"],
        )]

    @staticmethod
    def _healthcare_context(facts: Facts) -> bool:
        context = getattr(facts, "project_context", None)
        values = " ".join(str(getattr(context, key, "") or "").lower() for key in ("project_type", "project_business_context", "industry")) if context else ""
        return any(token in values for token in ("clinic", "health", "medical", "patient", "hospital"))
