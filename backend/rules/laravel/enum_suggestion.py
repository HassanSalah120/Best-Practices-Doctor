"""
Enum Suggestion Rule
Detects repeated string literals that should be PHP enums.
"""
import re
from collections import defaultdict

from rules.base import Rule
from schemas.facts import Facts, StringLiteral, StringOccurrence
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class EnumSuggestionRule(Rule):
    severity_weight = 0
    confidence = 'low'
    fix_suggestion = 'Address the enum suggestion by making the framework contract explicit and keeping the change local to the affected boundary.'
    examples = {}
    priority = 4
    group = 'Code Quality'
    applies_to = ['global']
    references = []
    related_rules = []
    false_positive_notes = 'This is a heuristic/style signal and may be acceptable when the team has an explicit convention for this pattern.'
    detection_type = 'ast'
    analysis_cost = 'medium'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'quality', 'concern': 'enum-suggestion'}
    """
    Detects groups of repeated string literals that form enum candidates.
    Uses context clustering (variable names, keys, etc.) to discover all enums at once.
    """

    id = "enum-suggestion"
    name = "Enum Suggestion"
    description = "Suggests creating PHP enums for clustered or repeated string literals"
    category = Category.DRY
    default_severity = Severity.LOW
    default_classification = FindingClassification.ADVISORY
    applicable_project_types = [
        "laravel_blade",
        "laravel_inertia_react",
        "laravel_inertia_vue",
        "laravel_api",
        "laravel_livewire",
    ]

    # Common enum patterns for high-confidence matching
    ENUM_PATTERNS = {
        "status": [
            "pending", "approved", "rejected", "completed", "active", "inactive",
            "open", "closed", "planned", "scheduled", "rescheduled", "no_show",
            "paid", "unpaid", "partially_paid", "received",
        ],
        "role": ["admin", "moderator", "editor", "viewer", "user", "guest"],
        "type": ["primary", "secondary", "danger", "warning", "success", "info"],
        "state": ["draft", "published", "archived", "hidden", "deleted"],
        "priority": ["low", "medium", "high", "urgent", "critical"],
        "channel": ["email", "sms", "whatsapp", "push", "in_app"],
        "game_status": ["waiting", "in_progress", "finished", "paused", "staging"],
        "game_phase": ["day", "night", "discussion", "voting", "setup", "reveal"],
        "player_status": ["alive", "dead", "spectator", "disconnected", "eliminated"],
    }

    # Strings that look like enum values but are common in Laravel framework contexts
    # (validation rules, route params, config keys, DocBlock annotations, DB columns).
    _FRAMEWORK_NOISE = {
        "confirmed", "default", "deleted", "user", "guest",
        "required", "nullable", "sometimes", "unique", "exists",
        "action", "cancelled", "id", "name", "email", "password",
        "iso2", "dial_code", "name_en", "name_ar", "max_users", "max_patients",
        "ip_address", "date", "type", "clinic", "like", "asc", "desc",
    }
    _NOISE_CONTEXTS = {
        "heading",
        "headings",
        "label",
        "labels",
        "column",
        "columns",
        "title",
        "titles",
        "message",
        "messages",
        "description",
        "descriptions",
        "name",
        "names",
        "email",
        "password",
        "route",
        "view",
        "icon",
        "reason",
        "reasons",
        "access_method",
        "reference_type",
        "action",
        "actions",
        "filter",
        "filters",
        "scope",
        "scopes",
        "payer_type",
        "record_type",
        "application_type",
        "document_type",
        "review_status",
        "kind",
        "source_type",
        "auditable_type",
        "target_type",
        "entity_type",
        "model_type",
        "content_type",
        "mime_type",
    }
    _NOISE_VALUES = {
        "yes", "no", "on", "off", "true", "false", "null", "none", "default",
    }
    _SQL_OPERATOR_VALUES = {"like", "ilike", "asc", "desc", "in", "not in", "between"}
    _ENUM_CONTEXT_HINTS = (
        "status",
        "state",
        "type",
        "role",
        "priority",
        "phase",
        "channel",
        "kind",
        "mode",
        "provider",
        "driver",
        "category",
    )

    # Patterns indicating enum is already being used
    _ENUM_USAGE_PATTERNS = [
        r"\w+Enum::\w+->value",  # StatusEnum::PENDING->value
        r"\w+Enum::\w+->name",   # StatusEnum::PENDING->name
        r"\w+Enum::class",       # StatusEnum::class
    ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._enum_usage_regex = [re.compile(p) for p in self._ENUM_USAGE_PATTERNS]

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings = []
        existing_enums = self._existing_enum_names(facts)
        has_enum_usage = self._check_for_existing_enum_usage(facts)

        # 1. Group values by context
        context_to_values = defaultdict(set)
        context_to_occurrences = defaultdict(list)

        for literal in facts.string_literals:
            val = literal.value
            for occ in literal.occurrences:
                # Skip translation files
                if "/lang/" in occ.file_path.lower().replace("\\", "/"):
                    continue

                if occ.context:
                    normalized_context = self._normalize_context(occ.context)
                    if not normalized_context:
                        continue
                    context_to_values[normalized_context].add(val)
                    context_to_occurrences[normalized_context].append(occ)

        # 2. Extract findings from context clusters
        for context, values in context_to_values.items():
            occs = context_to_occurrences[context]
            if not self._is_actionable_context_cluster(context, values, occs):
                continue
            # If enums are already common in the codebase, require strong enum-like context.
            if has_enum_usage and not self._is_enum_like_context(context):
                continue
            if self._matching_enum_exists(context, existing_enums):
                continue

            findings.append(self._create_cluster_finding(context, list(values), occs))

        # 3. Identify pattern-based groups (legacy but enriched)
        pattern_findings = self._find_enum_groups(facts.string_literals)
        # Avoid duplicate findings (if a pattern group was already found by context)
        detected_values = {tuple(sorted(f.metadata.get("values", []))) for f in findings if f.metadata and "values" in f.metadata}

        for pf in pattern_findings:
            p_values = tuple(sorted(pf.metadata.get("values", [])))
            if p_values not in detected_values:
                context = str((pf.metadata or {}).get("context", "") or "").lower()
                if self._matching_enum_exists(context, existing_enums):
                    continue
                if has_enum_usage:
                    continue
                findings.append(pf)
                detected_values.add(p_values)

        return findings

    def _existing_enum_names(self, facts: Facts) -> set[str]:
        names = {
            re.sub(r"[^a-z0-9]+", "", str(getattr(enum_info, "name", "") or "").lower())
            for enum_info in getattr(facts, "enums", []) or []
            if getattr(enum_info, "name", None)
        }
        for file_path in getattr(facts, "files", []) or []:
            normalized = str(file_path or "").replace("\\", "/")
            if not normalized.lower().endswith("enum.php"):
                continue
            stem = normalized.split("/")[-1].rsplit(".", 1)[0]
            clean = re.sub(r"[^a-z0-9]+", "", stem.lower())
            if clean:
                names.add(clean)
        return names

    def _matching_enum_exists(self, context: str, existing_enums: set[str]) -> bool:
        normalized = re.sub(r"[^a-z0-9]+", "", context.lower())
        if not normalized:
            return False
        return any(
            enum_name == normalized
            or enum_name == f"{normalized}enum"
            or enum_name.endswith(f"{normalized}enum")
            or normalized in self._tokenize_enum_name(enum_name)
            for enum_name in existing_enums
        )

    def _check_for_existing_enum_usage(self, facts: Facts) -> bool:
        """Check if the codebase already uses enums extensively."""
        # Check for enum files in the codebase
        enum_file_count = len(facts.enums) if hasattr(facts, 'enums') else 0
        if enum_file_count >= 2:
            return True

        # Check for enum usage patterns in class constant accesses
        enum_usage_count = 0
        for ref in getattr(facts, 'class_const_accesses', []):
            expr = getattr(ref, 'expression', '')
            if expr and any(pattern.search(expr) for pattern in self._enum_usage_regex):
                enum_usage_count += 1
                if enum_usage_count >= 3:
                    return True

        return False

    def _find_enum_groups(self, literals: list[StringLiteral]) -> list[Finding]:
        findings = []
        min_occurrences = int(self.config.thresholds.get("min_occurrences", 3) or 3)
        for pattern_name, pattern_values in self.ENUM_PATTERNS.items():
            matching_vals = []
            all_occs = []
            normalized_contexts: set[str] = set()

            for literal in literals:
                if literal.value.lower() in pattern_values:
                    relevant = [occ for occ in literal.occurrences if "/lang/" not in occ.file_path.lower().replace("\\", "/")]
                    if relevant:
                        matching_vals.append(literal.value)
                        all_occs.extend(relevant)
                        for occ in relevant:
                            normalized = self._normalize_context(getattr(occ, "context", None))
                            if normalized:
                                normalized_contexts.add(normalized)

            unique_vals = list(set(matching_vals))
            if len(unique_vals) < 3:
                continue
            enum_contexts = {ctx for ctx in normalized_contexts if self._is_enum_like_context(ctx)}
            if not enum_contexts:
                continue
            competing_contexts = {
                ctx for ctx in normalized_contexts if self._is_enum_like_context(ctx) and ctx != pattern_name
            }
            if competing_contexts:
                continue

            file_count = len({occ.file_path for occ in all_occs if occ.file_path})
            if len(all_occs) < max(min_occurrences, len(unique_vals)):
                continue
            if file_count < 2:
                continue

            findings.append(self._create_cluster_finding(pattern_name, list(set(matching_vals)), all_occs))

        return findings

    def _normalize_context(self, context: str | None) -> str:
        raw = str(context or "").strip().lower()
        if not raw:
            return ""
        normalized = re.sub(r"[^a-z0-9_]+", "_", raw).strip("_")
        if not normalized or normalized in self._FRAMEWORK_NOISE or normalized in self._NOISE_CONTEXTS:
            return ""
        if normalized.endswith("_name") or normalized.endswith("_title") or normalized.endswith("_label"):
            return ""
        return normalized

    def _is_actionable_context_cluster(
        self,
        context: str,
        values: set[str],
        occurrences: list[StringOccurrence],
    ) -> bool:
        cleaned_values = {str(value or "").strip().lower() for value in values if str(value or "").strip()}
        if len(cleaned_values) < 2:
            return False
        if any(value.isdigit() for value in cleaned_values):
            return False
        if cleaned_values.issubset(self._NOISE_VALUES):
            return False
        if cleaned_values & self._SQL_OPERATOR_VALUES:
            return False
        if any(self._looks_like_column_identifier(value) for value in cleaned_values):
            return False
        if any(self._looks_like_ui_label(value) for value in values):
            return False
        if any(value[:1].isupper() for value in values if value) and context in {"headings", "labels", "columns"}:
            return False

        file_count = len({occ.file_path for occ in occurrences if occ.file_path})
        if self._is_enum_like_context(context):
            if context in {"status", "state", "role", "priority"}:
                return file_count >= 2 and len(occurrences) >= max(3, len(cleaned_values))
            return len(cleaned_values) >= 3 and file_count >= 2 and len(occurrences) >= 4

        # Fallback for weaker contexts: only surface if values are repeated across files
        # and still look like canonical enum values.
        if any(not re.fullmatch(r"[a-z0-9_-]+", value) for value in cleaned_values):
            return False
        return len(cleaned_values) >= 3 and file_count >= 2 and len(occurrences) >= 4

    def _is_enum_like_context(self, context: str) -> bool:
        normalized = self._normalize_context(context)
        if not normalized:
            return False
        return any(
            normalized == hint
            or normalized.endswith(f"_{hint}")
            or normalized.startswith(f"{hint}_")
            for hint in self._ENUM_CONTEXT_HINTS
        )

    def _looks_like_column_identifier(self, value: str) -> bool:
        normalized = str(value or "").strip().lower()
        if not normalized:
            return False
        if normalized in self._FRAMEWORK_NOISE:
            return True
        if normalized in {"first_name", "last_name", "full_name", "clinic_name", "email", "phone_number"}:
            return True
        return bool(re.fullmatch(r"[a-z]+(?:_[a-z0-9]+)+", normalized)) and normalized.endswith(
            ("_id", "_name", "_email", "_title", "_label", "_at", "_code"),
        )

    def _looks_like_ui_label(self, value: str) -> bool:
        text = str(value or "").strip()
        if not text:
            return False
        # Prefer not to suggest enums for title-cased or sentence-like labels.
        if " " in text:
            return True
        return bool(text[:1].isupper() and text[1:].islower())

    def _tokenize_enum_name(self, enum_name: str) -> set[str]:
        expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", enum_name)
        return {
            re.sub(r"[^a-z0-9]+", "", token.lower())
            for token in re.split(r"[^A-Za-z0-9]+", expanded)
            if token
        }

    def _create_cluster_finding(self, context: str, values: list[str], occurrences: list[StringOccurrence]) -> Finding:
        first = occurrences[0] if occurrences else StringOccurrence(file_path="", line_number=0, context=context)
        enum_name = f"{context.title()}Enum"
        val_list = sorted(values)

        return self.create_finding(
            title=f"Create {enum_name} for related string literals",
            file=first.file_path,
            line_start=first.line_number,
            description=(
                f"Found related string literals used in the context of '{context}': "
                f"{', '.join(val_list)}. "
                f"These appear {len(occurrences)} times across the codebase."
            ),
            why_it_matters=(
                "Magic strings are error-prone and hard to refactor. "
                "PHP 8.1+ enums provide type safety and IDE autocompletion."
            ),
            suggested_fix=self._generate_enum_fix(context, val_list),
            code_example=self._generate_enum_example(context, val_list),
            metadata={"values": val_list, "context": context},
            tags=["enum", "dry", "type-safety"],
        )

    def _generate_enum_fix(self, context: str, values: list[str]) -> str:
        enum_name = f"{context.title()}Enum"
        return (
            f"1. Create `app/Enums/{enum_name}.php` with cases for: {', '.join(values)}\n"
            f"2. Add `$casts` to relevant Models: `'{context}' => {enum_name}::class`"
        )

    def _generate_enum_example(self, context: str, values: list[str]) -> str:
        enum_name = f"{context.title()}Enum"
        cases = "\n    ".join(f"case {v.upper().replace('-', '_').replace(' ', '_')} = '{v}';" for v in values)
        return f"""// app/Enums/{enum_name}.php
enum {enum_name}: string
{{
    {cases}
}}

// Usage in Model
protected $casts = ['{context}' => {enum_name}::class];"""
