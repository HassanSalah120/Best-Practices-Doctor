"""
SQL Injection Risk Rule (Heuristic)

Detects common patterns where raw SQL is built with variables/interpolation/concatenation.

Examples:
- DB::select("... $var ...")
- DB::select('...'.$var)
- ->whereRaw("x = $var")

We intentionally keep this conservative to avoid noise:
- If the query uses placeholders AND has bindings, we do not flag.
"""

from __future__ import annotations

import re
from pathlib import Path

from core.source_store import read_text_cached
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics

from ._parse_utils import (
    extract_paren_content,
    split_top_level_args,
    string_literal_is_interpolated,
)

_DB_RAW = re.compile(r"\bDB::\s*(select|statement|unprepared|raw)\s*\(", re.IGNORECASE)
_RAW_CHAIN = re.compile(r"(?:->|::)\s*(whereRaw|orWhereRaw|havingRaw|orderByRaw|selectRaw)\s*\(", re.IGNORECASE)
_REQUESTISH = re.compile(r"(\$request\b|request\s*\(|\$_(get|post|request)\b)", re.IGNORECASE)


def _arg_has_concat_or_var(arg: str) -> bool:
    a = (arg or "").strip()
    if not a:
        return False
    if string_literal_is_interpolated(a):
        return True
    if "$" in a:
        return True
    # Simple concatenation heuristic.
    if "." in a and re.search(r"\$\w+", a):
        return True
    return bool(a.startswith("$"))


def _arg_has_placeholder(arg: str) -> bool:
    if not arg:
        return False
    return "?" in arg or bool(re.search(r"(?<!:):[A-Za-z_]\w*", arg))


class SqlInjectionRiskRule(Rule):
    id = "sql-injection-risk"
    name = "SQL injection risk (raw SQL with variables)"
    description = "Detects raw SQL built with variables/interpolation/concatenation"
    category = Category.SECURITY
    default_severity = Severity.MEDIUM
    applicable_project_types: list[str] = []  # all
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Remove the sql injection risk (raw sql with variables) risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 3
    group = 'Injection Risks'
    applies_to = ['php-class', 'php-function']
    references = ['OWASP A03:2021 - Injection', 'CWE-89']
    related_rules = ['raw-sql']
    false_positive_notes = ''
    detection_type = 'ast'
    analysis_cost = 'medium'
    auto_fixable = False
    tags = {'domain': 'php', 'type': 'security', 'concern': 'sql-injection'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []

        for m in facts.methods:
            risky: list[str] = []
            req_hits = 0
            method_source: str | None = None

            for cs in m.call_sites or []:
                call = str(cs)

                # DB::select/statement/raw(...) etc
                dm = _DB_RAW.search(call)
                if dm:
                    inside = extract_paren_content(call, dm.end() - 1) or ""
                    args = split_top_level_args(inside)
                    if args:
                        first = args[0]
                        has_bindings = len(args) >= 2
                        if re.fullmatch(r"\$[A-Za-z_]\w*", first.strip()):
                            if method_source is None:
                                method_source = self._method_source(facts, m)
                            first = self._resolve_local_sql_expression(method_source, first)

                        if _arg_has_concat_or_var(first):
                            # Parameterized placeholder + bindings => do not flag unless the SQL itself embeds vars.
                            if has_bindings and _arg_has_placeholder(first) and not string_literal_is_interpolated(first) and "." not in first:
                                continue
                            if self._has_proven_numeric_sql_construction(
                                facts,
                                m,
                                first,
                                source=method_source,
                            ) or self._is_proven_static_subquery_construction(
                                facts,
                                m,
                                first,
                                source=method_source,
                            ):
                                continue
                            risky.append(f"DB::{dm.group(1).lower()}(...)")
                            if _REQUESTISH.search(inside) or _REQUESTISH.search(first):
                                req_hits += 1
                    continue

                # ->whereRaw / ::whereRaw
                rm = _RAW_CHAIN.search(call)
                if rm:
                    inside = extract_paren_content(call, rm.end() - 1) or ""
                    args = split_top_level_args(inside)
                    if not args:
                        continue
                    first = args[0]
                    has_bindings = len(args) >= 2
                    if re.fullmatch(r"\$[A-Za-z_]\w*", first.strip()):
                        if method_source is None:
                            method_source = self._method_source(facts, m)
                        first = self._resolve_local_sql_expression(method_source, first)

                    if not _arg_has_concat_or_var(first):
                        continue

                    if has_bindings and _arg_has_placeholder(first) and not string_literal_is_interpolated(first) and "." not in first:
                        continue

                    if self._has_proven_numeric_sql_construction(
                        facts,
                        m,
                        first,
                        source=method_source,
                    ) or self._is_proven_static_subquery_construction(
                        facts,
                        m,
                        first,
                        source=method_source,
                    ):
                        continue

                    risky.append(f"{rm.group(1)}(...)")
                    if _REQUESTISH.search(inside) or _REQUESTISH.search(first):
                        req_hits += 1

            if not risky:
                continue

            # Stabilize list ordering.
            uniq = []
            seen = set()
            for r in risky:
                if r in seen:
                    continue
                seen.add(r)
                uniq.append(r)

            conf = 0.75 if req_hits else 0.6
            extra = " (request input detected)" if req_hits else ""

            findings.append(
                self.create_finding(
                    title="Possible SQL injection risk",
                    context=m.method_fqn,
                    file=m.file_path,
                    line_start=m.line_start or 1,
                    line_end=m.line_end or None,
                    description=(
                        f"Method `{m.method_fqn}` appears to build raw SQL with variables/interpolation: "
                        + ", ".join(uniq)
                        + extra
                        + "."
                    ),
                    why_it_matters=(
                        "Interpolating variables into SQL strings can lead to SQL injection. Parameter binding "
                        "prevents attackers from altering query structure."
                    ),
                    suggested_fix=(
                        "1. Use query builder/Eloquent methods instead of raw SQL\n"
                        "2. If raw SQL is required, use placeholders and bindings (e.g., `whereRaw('id = ?', [$id])`)\n"
                        "3. Never concatenate raw user input into SQL strings\n"
                        "4. Add tests for malicious inputs (quotes, comments, UNION patterns)"
                    ),
                    tags=["security", "sql", "injection"],
                    confidence=conf,
                ),
            )

        return findings

    @staticmethod
    def _resolve_local_sql_expression(source: str, argument: str) -> str:
        """Resolve a simple local SQL variable only when its assignment is unambiguous.

        A single method-local assignment lets the rule distinguish a static or
        parameterized query stored in ``$sql`` from truly dynamic SQL. Multiple
        assignments remain unresolved and are conservatively reviewed.
        """
        variable = re.fullmatch(r"\$(?P<name>[A-Za-z_]\w*)", (argument or "").strip())
        if not variable or not source:
            return argument
        name = re.escape(variable.group("name"))
        assignments = [
            str(match.group("expr") or "").strip()
            for match in re.finditer(
                rf"(?<![\w$])\${name}\s*=(?!=)\s*(?P<expr>.*?);",
                source,
                re.DOTALL,
            )
        ]
        if len(assignments) != 1 or not assignments[0]:
            return argument
        return assignments[0]

    def _is_proven_static_subquery_construction(
        self,
        facts: Facts,
        method,
        sink_expression: str = "",
        *,
        source: str | None = None,
    ) -> bool:
        """Suppress raw SQL expressions where every interpolated variable is statically proven to be an internal compile-time subquery or constant.

        Recognizes internal query helper methods (e.g. $this->unallocatedExpression())
        that return constant subquery SQL fragments without dynamic parameters.
        """
        if not sink_expression:
            return False
        if _REQUESTISH.search(sink_expression):
            return False

        variables = set(re.findall(r"\$([A-Za-z_]\w*)", sink_expression))
        if not variables:
            return False

        if source is None:
            source = self._method_source(facts, method)
        if not source:
            return False

        rel = str(getattr(method, "file_path", "") or "").replace("\\", "/")
        file_text = ""
        if rel:
            path = Path(getattr(facts, "project_path", "") or ".") / rel
            file_text = read_text_cached(path) or ""

        for var_name in variables:
            escaped = re.escape(var_name)
            assignments = [
                str(match.group("expr") or "").strip()
                for match in re.finditer(
                    rf"(?<![\w$])\${escaped}\s*=(?!=)\s*(?P<expr>.*?);",
                    source,
                    re.DOTALL,
                )
            ]
            if not assignments:
                return False

            var_proven_static = False
            for expr in assignments:
                clean_expr = expr.strip()
                # 1. Direct static string literal
                if (
                    (clean_expr.startswith("'") and clean_expr.endswith("'"))
                    or (clean_expr.startswith('"') and clean_expr.endswith('"') and "$" not in clean_expr)
                ):
                    var_proven_static = True
                    break

                # 2. Call to private/protected zero-argument helper method: $this->fn() or self::fn()
                call_match = re.fullmatch(
                    r"(?:\$this\s*->|(?:self|static)\s*::)\s*(?P<fn>[A-Za-z_]\w*)\s*\(\s*\)",
                    clean_expr,
                    re.IGNORECASE,
                )
                if call_match and file_text:
                    fn_name = re.escape(call_match.group("fn"))
                    fn_match = re.search(
                        rf"function\s+{fn_name}\s*\(\s*\)(?:\s*:\s*[^{{]+)?\s*\{{(?P<body>.*?)\}}",
                        file_text,
                        re.IGNORECASE | re.DOTALL,
                    )
                    if fn_match:
                        body = fn_match.group("body").strip()
                        ret_match = re.search(
                            r"return\s+(?P<ret>['\"][^;]*['\"])\s*;",
                            body,
                            re.IGNORECASE | re.DOTALL,
                        )
                        if ret_match:
                            ret_val = ret_match.group("ret").strip()
                            if (
                                (ret_val.startswith("'") and ret_val.endswith("'"))
                                or (ret_val.startswith('"') and ret_val.endswith('"') and "$" not in ret_val)
                            ):
                                var_proven_static = True
                                break

                # 3. Class constant: self::CONST or static::CONST or Class::CONST
                const_match = re.fullmatch(
                    r"(?:[A-Za-z_]\w*|self|static)\s*::\s*(?P<const>[A-Za-z_]\w*)",
                    clean_expr,
                )
                if const_match and file_text:
                    const_name = re.escape(const_match.group("const"))
                    if re.search(
                        rf"const\s+{const_name}\s*=\s*['\"][^$\"']*['\"]\s*;",
                        file_text,
                        re.IGNORECASE,
                    ):
                        var_proven_static = True
                        break

            if not var_proven_static:
                return False

        return True

    def _has_proven_numeric_sql_construction(
        self,
        facts: Facts,
        method,
        sink_expression: str = "",
        *,
        source: str | None = None,
    ) -> bool:
        """Suppress dynamic CASE SQL only when every interpolated value is integer-normalized.

        This is deliberately narrower than treating casts as a general SQL
        sanitizer.  It recognizes numeric CASE expressions used for efficient
        bulk ordering/layout updates and still flags request strings, dynamic
        identifiers, and unproven variables.
        """
        if source is None:
            source = self._method_source(facts, method)
        if not source:
            return False

        if self._is_proven_numeric_fragment_builder(source, method, sink_expression):
            return True

        sql_strings = re.findall(r"['\"]([^'\"]*(?:\bCASE\b|\bWHEN\b|\bTHEN\b)[^'\"]*)['\"]", source, re.I)
        if not sql_strings:
            return False
        variables: set[str] = set()
        for sql in sql_strings:
            variables.update(re.findall(r"\$([A-Za-z_]\w*)", sql))
        if not variables:
            return False

        for name in variables:
            escaped = re.escape(name)
            direct_cast = re.search(
                rf"\${escaped}\s*=\s*(?:\(\s*int(?:eger)?\s*\)|intval\s*\()",
                source,
                re.I,
            )
            if direct_cast:
                continue

            foreach = re.search(
                rf"foreach\s*\(\s*\$(?P<collection>[A-Za-z_]\w*)[^)]*\bas\s+\${escaped}\b",
                source,
                re.I,
            )
            if foreach:
                collection = re.escape(str(foreach.group("collection") or ""))
                normalized_collection = re.search(
                    rf"\${collection}\s*=\s*array_map\s*\(\s*['\"]intval['\"]",
                    source,
                    re.I,
                )
                if normalized_collection:
                    continue
            return False
        return True

    def _is_proven_numeric_fragment_builder(self, source: str, method, sink_expression: str) -> bool:
        """Prove an implode-built SQL fragment from its exact numeric lineage."""
        implode = re.search(
            r"\bimplode\s*\(\s*[^,]+,\s*\$(?P<builder>[A-Za-z_]\w*)\s*\)",
            sink_expression or "",
            re.IGNORECASE | re.DOTALL,
        )
        if not implode:
            return False
        builder = str(implode.group("builder") or "")
        if not builder:
            return False

        initialized = re.search(
            rf"\${re.escape(builder)}\s*=\s*\[(?P<body>[^;]*)\]\s*;",
            source,
            re.IGNORECASE | re.DOTALL,
        )
        if not initialized or "$" in str(initialized.group("body") or ""):
            return False

        fragments = [
            str(match.group("expr") or "").strip()
            for match in re.finditer(
                rf"\${re.escape(builder)}\s*\[\s*\]\s*=\s*(?P<expr>[^;]+);",
                source,
                re.IGNORECASE,
            )
        ]
        if not fragments:
            return False

        numeric_vars, numeric_collections = self._numeric_provenance(source, method)
        for fragment in fragments:
            variables = set(re.findall(r"\$([A-Za-z_]\w*)", fragment))
            if not variables:
                continue
            if not variables.issubset(numeric_vars):
                return False
            # Dynamic identifiers/operators are never justified by numeric
            # value provenance. The fragment must contain a static SQL token.
            if not re.search(r"['\"][^'\"]*(?:CASE|WHEN|THEN|ELSE|END)[^'\"]*['\"]", fragment, re.I):
                return False

        # Avoid accidentally accepting a builder that is later replaced from
        # request data before the sink.
        reassignment = re.findall(rf"\${re.escape(builder)}\s*=\s*([^;]+);", source, re.I)
        return len(reassignment) == 1 and builder not in numeric_collections

    @staticmethod
    def _numeric_provenance(source: str, method) -> tuple[set[str], set[str]]:
        numeric: set[str] = set()
        numeric_collections: set[str] = set()

        for parameter in getattr(method, "parameters", []) or []:
            match = re.search(r"(?:^|[|?&\s])int\s+\$(?P<name>[A-Za-z_]\w*)", str(parameter), re.I)
            if match:
                numeric.add(match.group("name"))

        for match in re.finditer(
            r"\$(?P<name>[A-Za-z_]\w*)\s*=\s*(?:(?:\(\s*int(?:eger)?\s*\)|intval\s*\()[^;]+|\d+)\s*;",
            source,
            re.I,
        ):
            numeric.add(match.group("name"))

        for match in re.finditer(
            r"for\s*\(\s*\$(?P<name>[A-Za-z_]\w*)\s*=\s*\d+\s*;[^;]*;[^)]*(?:\+\+|--|\+=\s*\d+|-=\s*\d+)[^)]*\)",
            source,
            re.I | re.DOTALL,
        ):
            numeric.add(match.group("name"))

        assignments = list(
            re.finditer(
                r"\$(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<expr>[^;]+);",
                source,
                re.I | re.DOTALL,
            )
        )
        for assignment in assignments:
            expr = str(assignment.group("expr") or "")
            if (
                re.search(r"\barray_values\s*\(\s*array_map\s*\(", expr, re.I)
                and re.search(r"(?:\(\s*int(?:eger)?\s*\)|intval)", expr, re.I)
            ) or (
                re.search(r"->\s*map\s*\(", expr, re.I)
                and re.search(r"(?:\(\s*int(?:eger)?\s*\)|intval)", expr, re.I)
                and re.search(r"->\s*all\s*\(", expr, re.I)
            ):
                numeric_collections.add(assignment.group("name"))

        # Iterate because foreach values and array reads can feed later values.
        for _ in range(4):
            before = (len(numeric), len(numeric_collections))
            for match in re.finditer(
                r"foreach\s*\(\s*\$(?P<collection>[A-Za-z_]\w*)\s+as\s+"
                r"(?:(?:\$(?P<key>[A-Za-z_]\w*)\s*=>\s*)?\$(?P<value>[A-Za-z_]\w*))",
                source,
                re.I,
            ):
                collection = match.group("collection")
                if collection in numeric_collections:
                    numeric.add(match.group("value"))
                    if match.group("key"):
                        # array_values() and Collection::all() both yield a
                        # sequential list for the patterns accepted above.
                        numeric.add(match.group("key"))

            for assignment in assignments:
                name = assignment.group("name")
                expr = str(assignment.group("expr") or "").strip()
                array_read = re.fullmatch(
                    r"\$(?P<collection>[A-Za-z_]\w*)\s*\[\s*\$(?P<index>[A-Za-z_]\w*)\s*\]",
                    expr,
                )
                if array_read and array_read.group("collection") in numeric_collections and array_read.group("index") in numeric:
                    numeric.add(name)
                    continue
                variables = set(re.findall(r"\$([A-Za-z_]\w*)", expr))
                residual = re.sub(r"\$[A-Za-z_]\w*|\d+|[\s()+\-*/%]", "", expr)
                if variables and variables.issubset(numeric) and not residual:
                    numeric.add(name)
            if before == (len(numeric), len(numeric_collections)):
                break
        return numeric, numeric_collections

    @staticmethod
    def _method_source(facts: Facts, method) -> str:
        rel = str(getattr(method, "file_path", "") or "").replace("\\", "/")
        if not rel:
            return ""
        path = Path(getattr(facts, "project_path", "") or ".") / rel
        text = read_text_cached(path)
        if not text:
            return ""
        lines = text.splitlines()
        start = max(0, int(getattr(method, "line_start", 1) or 1) - 1)
        end = int(getattr(method, "line_end", 0) or 0)
        return "\n".join(lines[start:end or len(lines)])
