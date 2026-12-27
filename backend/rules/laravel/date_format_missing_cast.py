"""Date format missing cast rule.

Detects manual Carbon parsing of model attributes where an Eloquent datetime cast
is provably missing from either protected $casts or modern casts(): array.
"""
from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class DateFormatMissingCastRule(Rule):
    id = "date-format-missing-cast"
    name = "Date Format Missing Cast"
    description = "Detects manual date parsing of model attributes where an Eloquent datetime cast is missing"
    category = Category.DATA_INTEGRITY
    default_severity = Severity.MEDIUM
    type = "regex"
    regex_file_extensions = [".php"]
    severity_weight = 2
    confidence = "high"
    fix_suggestion = "Add date columns to model $casts array or casts() method as 'datetime'. Then call $model->date->format(...) directly."
    examples = {
        "bad": "$date = Carbon::parse($this->attributes['scheduled_at']);",
        "good": "// In model casts(): protected function casts(): array { return ['scheduled_at' => 'datetime']; }\n// Then access directly: $this->scheduled_at",
    }
    priority = 4
    group = "Laravel"
    applies_to = ["model"]
    references = ["https://laravel.com/docs/eloquent-mutators#attribute-casting"]
    related_rules = []
    false_positive_notes = "Only flags manual parsing of model attributes when absent from both $casts and casts(): array."
    detection_type = "regex"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "quality", "concern": "date-casts"}

    # Matches manual parsing on raw attributes:
    # Carbon::parse($this->attributes['foo']) or Carbon::createFromFormat(..., $this->attributes['foo'])
    _RAW_ATTRIBUTE_PARSE = re.compile(
        r"(?:Carbon|Date)::(?:parse|createFromFormat)\s*\([^;]*?\$this->(?:attributes\[['\"]([A-Za-z0-9_]+)['\"]\]|getRawOriginal\(\s*['\"]([A-Za-z0-9_]+)['\"]\s*\))",
        re.IGNORECASE,
    )

    # Matches manual parsing on properties:
    # Carbon::parse($this->foo) or Carbon::createFromFormat(..., $this->foo)
    _PROPERTY_PARSE = re.compile(
        r"(?:Carbon|Date)::(?:parse|createFromFormat)\s*\([^;]*?\$this->([A-Za-z_]\w*)",
        re.IGNORECASE,
    )

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        normalized_path = file_path.replace("\\", "/").lower()

        # Strict Model scope: only scan Model files (models directory or extending Model)
        is_in_models_dir = "/models/" in normalized_path or normalized_path.startswith("models/")
        is_model_subclass = "extends Model" in content or "extends Authenticatable" in content
        if not (is_in_models_dir or is_model_subclass):
            return []

        # Extract declared casts from both styles:
        # 1. protected $casts = [ ... ];
        # 2. protected function casts(): array { return [ ... ]; }
        declared_casts = self._extract_declared_casts(content)

        # Standard Eloquent timestamp columns are automatically cast to Carbon instances by Laravel
        standard_timestamps = {"created_at", "updated_at", "deleted_at"}

        # Extract known model attributes from $fillable, $guarded, or properties
        known_attributes = self._extract_known_attributes(content)

        findings: list[Finding] = []

        # 1. Check raw attribute access: $this->attributes['field'] or $this->getRawOriginal('field')
        for m in self._RAW_ATTRIBUTE_PARSE.finditer(content):
            field = m.group(1) or m.group(2)
            if not field:
                continue
            field_clean = field.lower().strip()
            if field_clean in declared_casts or field_clean in standard_timestamps:
                # Cast exists or timestamp is handled; redundant parsing, not a missing cast
                continue

            line = content.count("\n", 0, m.start()) + 1
            findings.append(
                self.create_finding(
                    title="Model attribute date parsing missing cast",
                    file=file_path,
                    line_start=line,
                    description=(
                        f"Model attribute `{field}` is manually parsed with Carbon but is missing from model `$casts` / `casts()`."
                    ),
                    why_it_matters=(
                        "Manual date parsing inside model accessors or methods duplicates parsing logic "
                        "and bypasses Eloquent's centralized date mutators."
                    ),
                    suggested_fix=f"Add `'{field}' => 'datetime'` to your model `$casts` array or `casts()` method.",
                    context=f"{file_path}:{line}",
                    confidence=0.90,
                    tags=["laravel", "quality", "dates", "eloquent"],
                )
            )

        # 2. Check property access: $this->field
        for m in self._PROPERTY_PARSE.finditer(content):
            field = m.group(1)
            if not field or field in {"attributes", "dates", "casts", "fillable", "guarded"}:
                continue
            field_clean = field.lower().strip()
            if field_clean in declared_casts or field_clean in standard_timestamps:
                continue

            line = content.count("\n", 0, m.start()) + 1

            # Check provenance: is this a verified model attribute or unknown/computed?
            if field_clean in known_attributes:
                # High confidence missing cast on known model attribute
                findings.append(
                    self.create_finding(
                        title="Model attribute date parsing missing cast",
                        file=file_path,
                        line_start=line,
                        description=(
                            f"Model attribute `${field}` is manually parsed with Carbon but is missing from model `$casts` / `casts()`."
                        ),
                        why_it_matters="Declaring datetime casts allows Eloquent to hydrate Carbon instances automatically.",
                        suggested_fix=f"Add `'{field}' => 'datetime'` to your model `$casts` array or `casts()` method.",
                        context=f"{file_path}:{line}",
                        confidence=0.85,
                        tags=["laravel", "quality", "dates", "eloquent"],
                    )
                )
            else:
                # Unknown provenance: advisory to check if it represents a database column
                findings.append(
                    self.create_finding(
                        title="Manual model date parsing (verify cast)",
                        file=file_path,
                        line_start=line,
                        description=(
                            f"Property `${field}` is manually parsed with Carbon. If this is a database column, add it to `$casts`."
                        ),
                        why_it_matters="If this property is an Eloquent attribute, an explicit datetime cast avoids manual parsing.",
                        suggested_fix=f"If `${field}` is a database column, add `'{field}' => 'datetime'` to `casts()`.",
                        context=f"{file_path}:{line}",
                        confidence=0.45,
                        severity=Severity.LOW,
                        tags=["laravel", "quality", "dates", "advisory"],
                    )
                )

        return findings

    def _extract_declared_casts(self, content: str) -> set[str]:
        """Extract all attribute names declared in $casts property or casts() method."""
        casts: set[str] = set()

        # 1. Legacy property: protected $casts = [ ... ];
        prop_match = re.search(r"protected\s+(?:\$[a-zA-Z0-9_]+\s*=\s*)?\$casts\s*=\s*\[([\s\S]*?)\];", content)
        if prop_match:
            body = prop_match.group(1)
            for m in re.finditer(r"['\"]([A-Za-z0-9_]+)['\"]\s*=>", body):
                casts.add(m.group(1).lower().strip())

        # 2. Modern method: protected function casts(): array { return [ ... ]; }
        method_match = re.search(r"function\s+casts\s*\(\s*\)\s*:\s*array\s*\{[\s\S]*?return\s*\[([\s\S]*?)\];", content)
        if method_match:
            body = method_match.group(1)
            for m in re.finditer(r"['\"]([A-Za-z0-9_]+)['\"]\s*=>", body):
                casts.add(m.group(1).lower().strip())

        # 3. Legacy $dates property: protected $dates = [ ... ];
        dates_match = re.search(r"protected\s+\$dates\s*=\s*\[([\s\S]*?)\];", content)
        if dates_match:
            body = dates_match.group(1)
            for m in re.finditer(r"['\"]([A-Za-z0-9_]+)['\"]", body):
                casts.add(m.group(1).lower().strip())

        return casts

    def _extract_known_attributes(self, content: str) -> set[str]:
        """Extract known model database attributes from fillable and property annotations."""
        attributes: set[str] = set()
        fillable_match = re.search(r"protected\s+\$fillable\s*=\s*\[([\s\S]*?)\];", content)
        if fillable_match:
            for m in re.finditer(r"['\"]([A-Za-z0-9_]+)['\"]", fillable_match.group(1)):
                attributes.add(m.group(1).lower().strip())

        # @property annotations: @property \Carbon\Carbon $scheduled_at
        for m in re.finditer(r"@property(?:\s+[\w\\|]+)?\s+\$([A-Za-z0-9_]+)", content):
            attributes.add(m.group(1).lower().strip())

        return attributes
