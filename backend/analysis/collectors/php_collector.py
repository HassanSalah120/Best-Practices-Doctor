"""PHP AST and regex facts collector."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import TYPE_CHECKING

from core.hashing import fast_hash_hex
from core.path_utils import normalize_rel_path
from core.source_store import read_text_cached
from schemas.facts import (
    AssocArrayLiteral,
    ClassConstAccess,
    ClassInfo,
    ConfigUsage,
    EnvUsage,
    FqcnReference,
    MethodInfo,
    QueryUsage,
    RelationAccess,
    StringLiteral,
    StringOccurrence,
    UseImport,
    ValidationUsage,
)

if TYPE_CHECKING:
    from analysis.facts_builder import FactsBuilder

_NON_MODEL_FACADES = {
    "File", "Storage", "Cache", "Redis", "Http", "Route", "Log", "Event",
    "Config", "Schema", "Gate", "Auth", "Session", "Cookie", "Crypt",
    "Hash", "Validator", "Response", "Request", "Str", "Arr", "Carbon",
    "Artisan", "App", "URL", "Lang", "View", "Blade",
}


class PhpCollector:
    """Collects facts from PHP files using Tree-sitter AST and regex fallback."""

    def __init__(self, builder: FactsBuilder) -> None:
        self.builder = builder

    def process_file(self, file_path: Path) -> None:
        """Process a PHP file and extract facts."""
        from analysis.facts_builder import _TREE_SITTER_NATIVE_LOCK

        try:
            content = read_text_cached(
                file_path,
                max_size_bytes=self.builder._max_scan_bytes(file_path),
            )
            file_hash = self.builder._get_file_hash(content)
            rel_path = normalize_rel_path(str(file_path.relative_to(self.builder.project_path)))

            # Track scanned files using relative paths for portability.
            self.builder._register_source_file(rel_path, file_hash)
            if self.builder.sidecar_collector.looks_like_migration_source(content):
                with self.builder._lock:
                    self.builder._migration_sources[rel_path] = content

            # Detect direct env() usage (best practice: env() only in config files).
            path_parts = {
                part.lower()
                for part in normalize_rel_path(rel_path).split("/")
                if part
            }
            if "config" not in path_parts:
                env_pat = re.compile(r"\benv\s*\(")
                env_hits = []
                for i, line in enumerate(content.splitlines(), start=1):
                    l = line.strip()
                    if not l or l.startswith("//") or l.startswith("#"):
                        continue
                    if env_pat.search(line):
                        env_hits.append(
                            EnvUsage(
                                file_path=rel_path,
                                line_number=i,
                                snippet=l[:200],
                            ),
                        )
                if env_hits:
                    with self.builder._lock:
                        self.builder._facts.env_usages.extend(env_hits)

            parsed = False
            ts_had_errors = False

            # Tree-sitter is the primary parser.
            with _TREE_SITTER_NATIVE_LOCK:
                self.builder._init_treesitter()
                if self.builder._local.php_parser:
                    try:
                        ts_had_errors = self.parse_php_treesitter(rel_path, content, file_hash, rel_path, True)
                        parsed = True
                        self.builder._increment_analysis_stat("php_ast_files")
                        if ts_had_errors:
                            self.builder._increment_analysis_stat("php_ast_error_files")
                            self.builder._append_analysis_sample(
                                "parse_error_samples",
                                {"language": "php", "file": rel_path, "error": "tree-sitter reported syntax errors"},
                            )
                    except Exception as e:
                        logger.error(f"Tree-sitter parsing failed for {rel_path}: {e}")
                        self.builder._increment_analysis_stat("php_ast_failures")
                        self.builder._append_analysis_sample(
                            "parse_error_samples",
                            {"language": "php", "file": rel_path, "error": str(e)},
                        )

            # Fallback to regex parsing only if Tree-sitter is unavailable/failed.
            if not parsed:
                self.builder._increment_analysis_stat("php_regex_fallback_files")
                self.parse_php_basic(rel_path, content, file_hash, rel_path)
            elif ts_had_errors:
                self.parse_php_basic(
                    rel_path,
                    content,
                    file_hash,
                    rel_path,
                    include_shared_extracts=False,
                    dedupe_existing=True,
                )

            # Supplemental heuristics for routes, broadcast channels, model attribute configs & string literals
            if self.builder.sidecar_collector.looks_like_route_source(rel_path, content):
                self.builder.sidecar_collector.extract_routes(rel_path, content)
                if "broadcast::channel" in content.lower():
                    self.builder.sidecar_collector.extract_broadcast_channels(rel_path, content)

            self.builder.sidecar_collector.extract_model_attribute_configs(rel_path, content)
            self.collect_string_literals(rel_path, content, content.split("\n"))

        except Exception as e:
            logger.warning(f"Error processing {file_path}: {e}")
            with self.builder._lock:
                self.builder.progress.errors.append(f"{file_path}: {e}")

    def parse_php_treesitter(self, file_path: str, content: str, file_hash: str, rel_path: str, is_ts: bool = False) -> bool:
        """Parse PHP using Tree-sitter."""
        import tree_sitter

        content_bytes = bytes(content, "utf8")
        tree = self.builder._local.php_parser.parse(content_bytes)
        root_node = tree.root_node
        has_errors = bool(getattr(root_node, "has_error", False))

        # 1. Basic Queries
        ns_query = self.builder._get_query(self.builder._local.php_lang, "(namespace_definition (namespace_name) @ns)")
        ns_cursor = tree_sitter.QueryCursor(ns_query)
        raw_captures = ns_cursor.captures(root_node)
        ns_caps = self.get_caps_dict(raw_captures)

        namespace = ns_caps["ns"][0].text.decode("utf8") if "ns" in ns_caps else ""
        try:
            self.builder._facts.php_namespaces[file_path] = namespace
        except Exception:
            pass

        # 1.1 Imports + FQCN references
        try:
            def _has_ancestor(node, types: set[str]) -> bool:
                cur = node
                while cur is not None:
                    if cur.type in types:
                        return True
                    cur = getattr(cur, "parent", None)
                return False

            use_query = self.builder._get_query(self.builder._local.php_lang, "(namespace_use_declaration) @use_decl")
            use_cursor = tree_sitter.QueryCursor(use_query)
            use_caps = self.get_caps_dict(use_cursor.captures(root_node))

            for use_node in use_caps.get("use_decl", []) or []:
                use_line = use_node.start_point.row + 1

                group_node = next((c for c in use_node.children if c.type == "namespace_use_group"), None)
                if group_node is not None:
                    prefix_node = next((c for c in use_node.children if c.type == "namespace_name"), None)
                    prefix = prefix_node.text.decode("utf8").lstrip("\\") if prefix_node else ""
                    for clause in group_node.children:
                        if clause.type != "namespace_use_clause":
                            continue
                        names = [c for c in clause.children if c.type == "name"]
                        if not names:
                            continue
                        sym = names[0].text.decode("utf8")
                        alias = names[1].text.decode("utf8") if len(names) > 1 else None
                        fqcn = f"{prefix}\\{sym}" if prefix else sym
                        fqcn = fqcn.lstrip("\\")
                        if not fqcn:
                            continue
                        self.builder._facts.use_imports.append(
                            UseImport(
                                file_path=file_path,
                                line_number=use_line,
                                fqcn=fqcn,
                                alias=alias,
                                import_type="class",
                            ),
                        )
                    continue

                for clause in use_node.children:
                    if clause.type != "namespace_use_clause":
                        continue

                    qn = next((c for c in clause.children if c.type == "qualified_name"), None)
                    if qn is None:
                        continue

                    fqcn = qn.text.decode("utf8").lstrip("\\")
                    if not fqcn:
                        continue

                    alias = None
                    for ch in clause.children:
                        if ch.type == "name" and ch.start_byte >= qn.end_byte:
                            alias = ch.text.decode("utf8")

                    self.builder._facts.use_imports.append(
                        UseImport(
                            file_path=file_path,
                            line_number=use_line,
                            fqcn=fqcn,
                            alias=alias,
                            import_type="class",
                        ),
                    )

            qn_query = self.builder._get_query(self.builder._local.php_lang, "(qualified_name) @qname")
            qn_cursor = tree_sitter.QueryCursor(qn_query)
            qn_caps = self.get_caps_dict(qn_cursor.captures(root_node))

            interesting_parent_kinds: dict[str, str] = {
                "object_creation_expression": "new",
                "scoped_call_expression": "static_call",
                "class_constant_access_expression": "class_const",
                "named_type": "type",
            }
            snippet_parent_types: set[str] = set(interesting_parent_kinds.keys())

            for qn in qn_caps.get("qname", []) or []:
                raw = qn.text.decode("utf8")
                if not raw.startswith("\\"):
                    continue

                if _has_ancestor(qn, {"namespace_use_declaration", "namespace_use_clause", "namespace_use_group"}):
                    continue

                fqcn = raw.lstrip("\\")
                if not fqcn:
                    continue

                parent = getattr(qn, "parent", None)
                kind = interesting_parent_kinds.get(getattr(parent, "type", ""), "other")

                snippet_node = parent if parent is not None and parent.type in snippet_parent_types else qn
                try:
                    snippet = content_bytes[snippet_node.start_byte : snippet_node.end_byte].decode("utf8", errors="replace")
                except Exception:
                    snippet = raw
                snippet = " ".join((snippet or "").strip().split())
                if len(snippet) > 200:
                    snippet = snippet[:197] + "..."

                self.builder._facts.fqcn_references.append(
                    FqcnReference(
                        file_path=file_path,
                        line_number=qn.start_point.row + 1,
                        fqcn=fqcn,
                        raw=raw,
                        kind=kind,
                        snippet=snippet,
                    ),
                )
        except Exception:
            pass

        # 1.2 Class constant access expressions
        try:
            cc_query = self.builder._get_query(
                self.builder._local.php_lang,
                "(class_constant_access_expression) @cc",
            )
            cc_cursor = tree_sitter.QueryCursor(cc_query)
            cc_caps = self.get_caps_dict(cc_cursor.captures(root_node))
            for node in cc_caps.get("cc", []) or []:
                raw = node.text.decode("utf8", errors="replace")
                s = " ".join((raw or "").strip().split())
                if not s.endswith("::class"):
                    continue
                if len(s) > 200:
                    s = s[:197] + "..."
                self.builder._facts.class_const_accesses.append(
                    ClassConstAccess(
                        file_path=file_path,
                        line_number=node.start_point.row + 1,
                        expression=s,
                    ),
                )
        except Exception:
            pass

        # Classes
        class_query = self.builder._get_query(self.builder._local.php_lang, """
            (class_declaration
                name: (name) @class_name
                (base_clause (qualified_name) @parent)?
                (class_interface_clause (qualified_name) @implements)?
            )
        """)

        # Top-level functions
        func_query = self.builder._get_query(
            self.builder._local.php_lang,
            """
            (function_definition
              name: (name) @fn_name
              parameters: (formal_parameters) @params
            ) @fn_def
            """,
        )

        class_cursor = tree_sitter.QueryCursor(class_query)
        raw_captures = class_cursor.captures(root_node)
        class_caps = self.get_caps_dict(raw_captures)

        if "class_name" in class_caps:
            for name_node in class_caps["class_name"]:
                node = name_node.parent
                class_name = name_node.text.decode("utf8")

                parent = ""
                implements = []
                is_abstract = False
                is_final = False

                for child in node.children:
                    if child.type == "base_clause":
                        if child.child_count > 1:
                            parent = child.child(1).text.decode("utf8")
                    elif child.type == "class_interface_clause":
                        implements = [c.text.decode("utf8") for c in child.children if c.type == "name"]
                    elif child.type == "abstract_modifier":
                        is_abstract = True
                    elif child.type == "final_modifier":
                        is_final = True

                fqcn = f"{namespace}\\{class_name}" if namespace else class_name
                is_controller = "Controller" in class_name or "Controller" in parent
                is_model = parent in ["Model", "Eloquent"] or "Model" in file_path

                cls_line_start = node.start_point.row + 1
                cls_line_end = node.end_point.row + 1

                class_info = ClassInfo(
                    name=class_name,
                    namespace=namespace,
                    fqcn=fqcn,
                    file_path=file_path,
                    file_hash=file_hash,
                    extends=parent,
                    implements=implements,
                    is_abstract=is_abstract,
                    is_final=is_final,
                    is_controller=is_controller,
                    is_model=is_model,
                    line_start=cls_line_start,
                    line_end=cls_line_end,
                )

                self.register_class_info(class_info)

                class_body = next((c for c in node.children if c.type == "declaration_list"), None)
                if class_body:
                    for member in class_body.children:
                        if member.type == "method_declaration":
                            self.extract_ts_method(member, class_info, content)

        # Top-level functions
        try:
            func_cursor = tree_sitter.QueryCursor(func_query)
            func_caps = self.get_caps_dict(func_cursor.captures(root_node))
            for fn_node in func_caps.get("fn_def", []):
                self.extract_ts_function(fn_node, namespace, file_path, file_hash, content)
        except Exception:
            pass

        # Legacy script code
        try:
            pt = getattr(getattr(self.builder.project_info, "project_type", None), "value", "")
            if pt in {"native_php", "php_mvc"}:
                self.extract_ts_script(root_node, namespace, file_path, file_hash, content)
        except Exception:
            pass
        return has_errors

    def extract_calls_from_node(self, body_node, content: str) -> tuple[list[str], list[str], list[str]]:
        """Extract call sites/instantiations/throws from a Tree-sitter node (body)."""
        import tree_sitter

        calls: list[str] = []
        instantiations: list[str] = []
        throws: list[str] = []

        try:
            call_query = self.builder._get_query(
                self.builder._local.php_lang,
                """
                (member_call_expression) @member_call
                (scoped_call_expression) @scoped_call
                (function_call_expression) @function_call
                (class_constant_access_expression (qualified_name) @class_const)
                (class_constant_access_expression (name) @class_const_simple)
                (object_creation_expression (qualified_name) @class)
                (object_creation_expression (name) @class_simple)
                (throw_expression (object_creation_expression (qualified_name) @exception))
                (throw_expression (object_creation_expression (name) @exception_simple))
                """,
            )
            call_cursor = tree_sitter.QueryCursor(call_query)
            raw_captures = call_cursor.captures(body_node)
            call_caps = self.get_caps_dict(raw_captures)

            if "member_call" in call_caps:
                calls.extend([n.text.decode("utf8") for n in call_caps["member_call"]])
            if "scoped_call" in call_caps:
                calls.extend([n.text.decode("utf8") for n in call_caps["scoped_call"]])
            if "function_call" in call_caps:
                calls.extend([n.text.decode("utf8") for n in call_caps["function_call"]])
            if "class_const" in call_caps:
                calls.extend([n.text.decode("utf8") for n in call_caps["class_const"]])
            if "class_const_simple" in call_caps:
                calls.extend([n.text.decode("utf8") for n in call_caps["class_const_simple"]])
            if "class" in call_caps:
                instantiations.extend([n.text.decode("utf8") for n in call_caps["class"]])
            if "class_simple" in call_caps:
                instantiations.extend([n.text.decode("utf8") for n in call_caps["class_simple"]])
            if "exception" in call_caps:
                throws.extend([n.text.decode("utf8") for n in call_caps["exception"]])
            if "exception_simple" in call_caps:
                throws.extend([n.text.decode("utf8") for n in call_caps["exception_simple"]])
        except Exception:
            return ([], [], [])

        def _uniq(xs: list[str]) -> list[str]:
            seen: set[str] = set()
            out: list[str] = []
            for x in xs:
                if x in seen:
                    continue
                seen.add(x)
                out.append(x)
            return out

        return (_uniq(calls), _uniq(instantiations), _uniq(throws))

    def extract_ts_function(self, fn_node, namespace: str, file_path: str, file_hash: str, content: str) -> None:
        name_node = fn_node.child_by_field_name("name")
        if not name_node:
            return

        fn_name = name_node.text.decode("utf8")
        params_node = fn_node.child_by_field_name("parameters")
        params: list[str] = []
        if params_node:
            params = [p.text.decode("utf8") for p in params_node.children if "parameter" in p.type]

        start_line = fn_node.start_point.row + 1
        end_line = fn_node.end_point.row + 1
        loc = max(0, end_line - start_line + 1)

        body_node = fn_node.child_by_field_name("body")
        calls, instantiations, throws = ([], [], [])
        if body_node:
            calls, instantiations, throws = self.extract_calls_from_node(body_node, content)

        cls = f"{namespace}\\<function>" if namespace else "<function>"

        self.builder._facts.methods.append(
            MethodInfo(
                name=fn_name,
                class_name=cls,
                class_fqcn=None,
                file_path=file_path,
                file_hash=file_hash,
                parameters=params,
                visibility="public",
                line_start=start_line,
                line_end=end_line,
                loc=loc,
                call_sites=calls,
                instantiations=instantiations,
                throws=throws,
            ),
        )

    def extract_ts_script(self, root_node, namespace: str, file_path: str, file_hash: str, content: str) -> None:
        skip = {
            "php_tag",
            "namespace_definition",
            "use_declaration",
            "class_declaration",
            "interface_declaration",
            "trait_declaration",
            "function_definition",
            "comment",
        }

        script_nodes = [c for c in root_node.children if c.is_named and c.type not in skip]
        if not script_nodes:
            return

        start_line = min(n.start_point.row for n in script_nodes) + 1
        end_line = max(n.end_point.row for n in script_nodes) + 1
        loc = max(0, end_line - start_line + 1)

        calls: list[str] = []
        instantiations: list[str] = []
        throws: list[str] = []
        for n in script_nodes:
            c, i, t = self.extract_calls_from_node(n, content)
            calls.extend(c)
            instantiations.extend(i)
            throws.extend(t)

        def _uniq(xs: list[str]) -> list[str]:
            seen: set[str] = set()
            out: list[str] = []
            for x in xs:
                if x in seen:
                    continue
                seen.add(x)
                out.append(x)
            return out

        calls = _uniq(calls)
        instantiations = _uniq(instantiations)
        throws = _uniq(throws)

        self.builder._facts.methods.append(
            MethodInfo(
                name="__script__",
                class_name=file_path,
                class_fqcn=None,
                file_path=file_path,
                file_hash=file_hash,
                parameters=[],
                visibility="public",
                line_start=start_line,
                line_end=end_line,
                loc=loc,
                call_sites=calls,
                instantiations=instantiations,
                throws=throws,
            ),
        )

    def extract_ts_method(self, method_node, class_info: ClassInfo, content: str) -> None:
        import tree_sitter

        name_node = method_node.child_by_field_name("name")
        if not name_node:
            return

        method_name = name_node.text.decode("utf8")

        visibility = "public"
        for child in method_node.children:
            if child.type == "visibility_modifier":
                vis = child.text.decode("utf8").strip().lower()
                if "private" in vis:
                    visibility = "private"
                elif "protected" in vis:
                    visibility = "protected"
                elif "public" in vis:
                    visibility = "public"
                break

        start_line = method_node.start_point.row + 1
        end_line = method_node.end_point.row + 1

        method_body_node = method_node.child_by_field_name("body")
        method_body = method_body_node.text.decode("utf8") if method_body_node else ""

        params_node = method_node.child_by_field_name("parameters")
        params = []
        if params_node:
            params = [p.text.decode("utf8") for p in params_node.children if "parameter" in p.type]

        calls = []
        instantiations = []
        throws = []

        if method_body_node:
            call_query = self.builder._get_query(
                self.builder._local.php_lang,
                """
                (member_call_expression) @member_call
                (scoped_call_expression) @scoped_call
                (function_call_expression) @function_call
                (object_creation_expression (qualified_name) @class)
                (object_creation_expression (name) @class_simple)
                (throw_expression (object_creation_expression (qualified_name) @exception))
                (throw_expression (object_creation_expression (name) @exception_simple))
                """,
            )

            call_cursor = tree_sitter.QueryCursor(call_query)
            raw_captures = call_cursor.captures(method_body_node)
            call_caps = self.get_caps_dict(raw_captures)

            if "member_call" in call_caps:
                calls.extend([n.text.decode("utf8") for n in call_caps["member_call"]])
            if "scoped_call" in call_caps:
                calls.extend([n.text.decode("utf8") for n in call_caps["scoped_call"]])
            if "function_call" in call_caps:
                calls.extend([n.text.decode("utf8") for n in call_caps["function_call"]])
            if "class" in call_caps:
                instantiations.extend([n.text.decode("utf8") for n in call_caps["class"]])
            if "class_simple" in call_caps:
                instantiations.extend([n.text.decode("utf8") for n in call_caps["class_simple"]])
            if "exception" in call_caps:
                throws.extend([n.text.decode("utf8") for n in call_caps["exception"]])
            if "exception_simple" in call_caps:
                throws.extend([n.text.decode("utf8") for n in call_caps["exception_simple"]])

        imports_used = [
            item.fqcn
            for item in self.builder._facts.use_imports
            if item.file_path == class_info.file_path
        ]

        method_info = MethodInfo(
            name=method_name,
            class_name=class_info.name,
            class_fqcn=class_info.fqcn,
            file_path=class_info.file_path,
            file_hash=class_info.file_hash,
            visibility=visibility,
            line_start=start_line,
            line_end=end_line,
            loc=end_line - start_line + 1,
            parameters=params,
            call_sites=calls,
            instantiations=instantiations,
            throws=throws,
            imports_used=sorted(set(imports_used)),
        )

        self.builder._facts.methods.append(method_info)

        if method_body_node:
            self.extract_validations_ts(class_info.file_path, method_name, method_body_node, content, start_line, class_info.fqcn)
            self.extract_queries_ts(class_info.file_path, method_name, method_body_node, content, start_line)
            self.extract_relation_accesses_ts(class_info.file_path, method_name, method_body_node, content, start_line, class_info.fqcn)
            self.extract_assoc_arrays_ts(class_info.file_path, method_name, method_body_node, content, start_line, class_info.fqcn)
            self.extract_config_usages_ts(class_info.file_path, method_name, method_body_node, content, start_line, class_info.fqcn)
            self.collect_duplicate_candidate_ts(class_info.file_path, start_line, end_line, method_body_node, content)
        elif method_body:
            if "validate" in method_body:
                self.extract_validation(class_info.file_path, method_name, method_body, start_line)

    def get_caps_dict(self, captures) -> dict[str, list]:
        """Convert tree-sitter captures (list or dict) to a dictionary of lists."""
        if isinstance(captures, dict):
            return captures
        caps = {}
        for item in captures:
            node = item[0]
            tag = item[-1]
            if not isinstance(tag, str):
                tag = str(tag)
            if tag not in caps:
                caps[tag] = []
            caps[tag].append(node)
        return caps

    def parse_php_basic(
        self,
        file_path: str,
        content: str,
        file_hash: str,
        rel_path: str,
        *,
        include_shared_extracts: bool = True,
        dedupe_existing: bool = False,
    ) -> None:
        """Basic regex-based PHP parsing (fallback for Tree-sitter)."""
        lines = content.split("\n")

        namespace_match = re.search(r"namespace\s+([\w\\]+);", content)
        namespace = namespace_match.group(1) if namespace_match else ""

        class_match = re.search(
            r"class\s+(\w+)"
            r"(?:\s+extends\s+(\\?[\w\\]+))?"
            r"(?:\s+implements\s+([\\\w,\s]+))?",
            content,
        )

        if class_match:
            class_name = class_match.group(1)
            parent = class_match.group(2) or ""
            implements = class_match.group(3) or ""
            interfaces = [i.strip() for i in implements.split(",")] if implements else []

            is_controller = "Controller" in class_name or "Controller" in parent
            is_model = parent in ["Model", "Eloquent"] or "Model" in file_path

            fqcn = f"{namespace}\\{class_name}" if namespace else class_name

            cls_line_start = content[:class_match.start()].count("\n") + 1
            cls_line_end = cls_line_start
            open_brace = -1
            end_idx = None
            try:
                open_brace = content.find("{", class_match.end())
                if open_brace != -1:
                    depth = 0
                    for i in range(open_brace, len(content)):
                        ch = content[i]
                        if ch == "{":
                            depth += 1
                        elif ch == "}":
                            depth -= 1
                            if depth == 0:
                                end_idx = i
                                break
                    if end_idx is not None:
                        cls_line_end = content[: end_idx + 1].count("\n") + 1
            except Exception:
                pass

            class_info = ClassInfo(
                name=class_name,
                namespace=namespace,
                fqcn=fqcn,
                file_path=file_path,
                file_hash=file_hash,
                extends=parent,
                implements=interfaces,
                is_controller=is_controller,
                is_model=is_model,
                line_start=cls_line_start,
                line_end=cls_line_end,
            )

            self.register_class_info(class_info, dedupe_existing=dedupe_existing)

            method_pattern = re.compile(
                r"(public|protected|private)\s+function\s+(\w+)\s*\(([^)]*)\)",
                re.MULTILINE,
            )

            for match in method_pattern.finditer(content):
                visibility = match.group(1)
                method_name = match.group(2)
                params = match.group(3)
                if open_brace != -1:
                    if match.start() < open_brace or (end_idx is not None and match.start() > end_idx):
                        continue
                    if self.php_class_scope_depth(content, open_brace, match.start()) != 1:
                        continue

                method_start = content[:match.start()].count("\n") + 1

                sig_end = match.end()
                open_brace = content.find("{", sig_end)
                close_brace = None
                if open_brace != -1:
                    depth = 0
                    for i in range(open_brace, len(content)):
                        ch = content[i]
                        if ch == "{":
                            depth += 1
                        elif ch == "}":
                            depth -= 1
                            if depth == 0:
                                close_brace = i
                                break
                if close_brace is None:
                    close_brace = min(len(content) - 1, sig_end + 2000)

                method_body = content[match.start() : close_brace + 1]
                method_end = content[: close_brace + 1].count("\n") + 1

                call_pattern = re.compile(r"(?:\$\w+|(?:\w+::\w+)|->)\s*\w+\s*\(")
                call_sites = [m.group(0).strip() for m in call_pattern.finditer(method_body)]

                imports = []
                use_pattern = re.compile(r"use\s+([\w\\]+);")
                for use_match in use_pattern.finditer(content[:match.start()]):
                    imports.append(use_match.group(1))

                instantiation_pattern = re.compile(r"new\s+([\w\\]+)")
                instantiations = [m.group(1) for m in instantiation_pattern.finditer(method_body)]

                throw_pattern = re.compile(r"throw\s+new\s+([\w\\]+)")
                throws = [m.group(1) for m in throw_pattern.finditer(method_body)]

                class_fqcn = f"{namespace}\\{class_name}" if namespace else class_name
                method_fqn = f"{class_fqcn}::{method_name}"

                if dedupe_existing and self.has_existing_method_fact(file_path, method_fqn):
                    continue

                method_info = MethodInfo(
                    name=method_name,
                    class_name=class_name,
                    class_fqcn=class_fqcn,
                    file_path=file_path,
                    file_hash=file_hash,
                    visibility=visibility,
                    line_start=method_start,
                    line_end=method_end,
                    loc=method_end - method_start + 1,
                    parameters=[p.strip() for p in params.split(",") if p.strip()],
                    return_type="",
                    call_sites=call_sites,
                    instantiations=instantiations,
                    throws=throws,
                    imports_used=sorted(set(imports)),
                )

                self.builder._facts.methods.append(method_info)

                if "validate(" in method_body or "validated(" in method_body:
                    self.extract_validation(file_path, method_name, method_body, method_start)

                if any(p in method_body for p in ["::where", "::find", "::all", "->get(", "->first("]):
                    self.extract_queries(file_path, method_name, method_body, method_start)

                self.collect_duplicate_candidate(file_path, method_start, method_end, method_body)

        if include_shared_extracts:
            if "routes/" in rel_path or "routes\\" in rel_path:
                self.builder.sidecar_collector.extract_routes(file_path, content)

            self.collect_string_literals(file_path, content, lines)

    def register_class_info(self, class_info: ClassInfo, *, dedupe_existing: bool = False) -> None:
        """Append a class fact and populate specialized Laravel buckets."""
        if not dedupe_existing or not self.has_existing_class_fact(class_info.file_path, class_info.fqcn):
            self.builder._facts.classes.append(class_info)

        for bucket in self.class_fact_buckets(class_info):
            if dedupe_existing and self.has_existing_class_fact(class_info.file_path, class_info.fqcn, bucket=bucket):
                continue
            getattr(self.builder._facts, bucket).append(class_info)

    def class_fact_buckets(self, class_info: ClassInfo) -> list[str]:
        low_path = normalize_rel_path(str(getattr(class_info, "file_path", "") or "")).lower()
        name = str(getattr(class_info, "name", "") or "").lower()
        parent = str(getattr(class_info, "extends", "") or "").lower()
        parent_base = parent.replace("/", "\\").split("\\")[-1]
        implements = {str(item or "").lower() for item in (getattr(class_info, "implements", []) or [])}
        implement_bases = {
            item.replace("/", "\\").split("\\")[-1]
            for item in implements
        }

        buckets: list[str] = []

        def _add(bucket: str) -> None:
            if bucket not in buckets and hasattr(self.builder._facts, bucket):
                buckets.append(bucket)

        if name.endswith("controller") or parent_base.endswith("controller") or "/http/controllers/" in low_path:
            _add("controllers")
        if parent_base in {"model", "eloquent"} or "/models/" in low_path:
            _add("models")
        if "/services/" in low_path or name.endswith("service"):
            _add("services")
        if "/http/requests/" in low_path or parent_base == "formrequest":
            _add("form_requests")
        if "/repositories/" in low_path or "/repository/" in low_path or name.endswith("repository"):
            _add("repositories")
        if "/exceptions/" in low_path or name.endswith("exception"):
            _add("exceptions")
        if "/middleware/" in low_path or name.endswith("middleware"):
            _add("middleware")
        if "/jobs/" in low_path or ("shouldqueue" in implement_bases and "/listeners/" not in low_path and "/notifications/" not in low_path):
            _add("jobs")
        if "/events/" in low_path or name.endswith("event") or {"shouldbroadcast", "shouldbroadcastnow"} & implement_bases:
            _add("events")
        if "/listeners/" in low_path or name.endswith("listener"):
            _add("listeners")
        if "/notifications/" in low_path or parent_base.endswith("notification") or name.endswith("notification"):
            _add("notifications")
        if "/mail/" in low_path or "/mailables/" in low_path or parent_base.endswith("mailable") or name.endswith("mailable"):
            _add("mailables")
        if "/observers/" in low_path or name.endswith("observer"):
            _add("observers")
        if "/policies/" in low_path or name.endswith("policy"):
            _add("policies")
        if "/console/commands/" in low_path or "/commands/" in low_path or name.endswith("command"):
            _add("commands")

        return buckets

    def has_existing_class_fact(self, file_path: str, fqcn: str, bucket: str = "classes") -> bool:
        items = getattr(self.builder._facts, bucket, []) or []
        return any(
            str(getattr(item, "file_path", "") or "") == file_path
            and str(getattr(item, "fqcn", "") or "") == fqcn
            for item in items
        )

    def has_existing_method_fact(self, file_path: str, method_fqn: str) -> bool:
        return any(
            str(getattr(item, "file_path", "") or "") == file_path
            and str(getattr(item, "method_fqn", "") or "") == method_fqn
            for item in (self.builder._facts.methods or [])
        )

    def php_class_scope_depth(self, content: str, class_open_brace: int, position: int) -> int:
        depth = 1
        for idx in range(class_open_brace + 1, min(position, len(content))):
            ch = content[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
        return depth

    def extract_validation(self, file_path: str, method_name: str, body: str, line_num: int) -> None:
        """Extract validation rules from method body."""
        validate_match = re.search(r"validate\s*\(\s*\[([^\]]+)\]", body, re.DOTALL)
        if validate_match:
            rules_str = validate_match.group(1)
            rules = {}
            rule_pattern = re.compile(r"['\"](\w+)['\"]\s*=>\s*['\"]([^'\"]+)['\"]")
            for match in rule_pattern.finditer(rules_str):
                field = match.group(1)
                rule_list = match.group(2).split("|")
                rules[field] = rule_list

            if rules:
                validation = ValidationUsage(
                    file_path=file_path,
                    method_name=method_name,
                    line_number=line_num,
                    validation_type="inline",
                    rules=rules,
                )
                self.builder._facts.validations.append(validation)

        make_match = re.search(r"Validator::make\s*\(\s*[^,]+,\s*\[([^\]]+)\]", body, re.DOTALL)
        if make_match:
            rules_str = make_match.group(1)
            rules = {}
            rule_pattern = re.compile(r"['\"](\w+)['\"]\s*=>\s*['\"]([^'\"]+)['\"]")
            for match in rule_pattern.finditer(rules_str):
                field = match.group(1)
                rule_list = match.group(2).split("|")
                rules[field] = rule_list
            self.builder._facts.validations.append(
                ValidationUsage(
                    file_path=file_path,
                    method_name=method_name,
                    line_number=line_num,
                    validation_type="validator_make",
                    rules=rules,
                ),
            )

    def extract_validations_ts(
        self,
        file_path: str,
        method_name: str,
        method_body_node,
        content: str,
        method_start_line: int,
        class_fqcn: str | None = None,
    ) -> None:
        """Tree-sitter-based validation extraction (primary)."""
        import tree_sitter

        if not self.builder._local.php_lang:
            return

        q = self.builder._get_query(
            self.builder._local.php_lang,
            """
            (member_call_expression) @member
            (scoped_call_expression) @scoped
            (function_call_expression) @fn
            """,
        )
        cur = tree_sitter.QueryCursor(q)
        caps = self.get_caps_dict(cur.captures(method_body_node))

        def _line(node) -> int:
            return method_start_line + content[method_body_node.start_byte:node.start_byte].count("\n")

        def _decode(node) -> str:
            return content[node.start_byte:node.end_byte]

        def _strip_quotes(s: str) -> str:
            s = s.strip()
            if len(s) >= 2 and ((s[0] == s[-1] == "'") or (s[0] == s[-1] == '"')):
                return s[1:-1]
            return s

        def _parse_rules_from_array_node(arr_node) -> dict[str, list[str]]:
            rules: dict[str, list[str]] = {}
            if not arr_node or arr_node.type != "array_creation_expression":
                return rules

            for init in arr_node.children:
                if not init.is_named or init.type != "array_element_initializer":
                    continue

                init_txt = _decode(init)
                if "=>" not in init_txt:
                    continue

                named = [c for c in init.children if c.is_named]
                if len(named) < 2:
                    continue

                key_node = named[0]
                val_node = named[-1]
                key_txt = _strip_quotes(_decode(key_node))
                if not key_txt:
                    continue

                vals: list[str] = []
                if val_node.type in {"string", "encapsed_string"}:
                    raw = _strip_quotes(_decode(val_node))
                    if raw:
                        vals = [p.strip() for p in raw.split("|") if p.strip()]
                elif val_node.type == "array_creation_expression":
                    for inner in val_node.children:
                        if not inner.is_named or inner.type != "array_element_initializer":
                            continue
                        inner_named = [c for c in inner.children if c.is_named]
                        if not inner_named:
                            continue
                        v = inner_named[-1]
                        if v.type in {"string", "encapsed_string"}:
                            raw = _strip_quotes(_decode(v))
                            if raw:
                                vals.append(raw)
                if vals:
                    rules[key_txt] = vals

            return rules

        seen: set[tuple[int, str]] = set()

        for node in caps.get("member", []):
            name_node = node.child_by_field_name("name")
            if not name_node:
                continue
            if _decode(name_node) != "validate":
                continue

            args_node = node.child_by_field_name("arguments")
            rules: dict[str, list[str]] = {}
            if args_node:
                arr_node = None
                for ch in args_node.children:
                    if ch.is_named and ch.type == "argument" and ch.child_count:
                        cand = next((c for c in ch.children if c.is_named), None)
                        if cand and cand.type == "array_creation_expression":
                            arr_node = cand
                            break
                rules = _parse_rules_from_array_node(arr_node)

            line_no = _line(node)
            key = (line_no, "inline")
            if key in seen:
                continue
            seen.add(key)

            self.builder._facts.validations.append(
                ValidationUsage(
                    file_path=file_path,
                    method_name=method_name,
                    line_number=line_no,
                    validation_type="inline",
                    rules=rules,
                    form_request_class=None,
                ),
            )

        for node in caps.get("scoped", []):
            scope_node = node.child_by_field_name("scope")
            name_node = node.child_by_field_name("name")
            if not scope_node or not name_node:
                continue
            if _decode(scope_node) != "Validator":
                continue
            if _decode(name_node) != "make":
                continue

            args_node = node.child_by_field_name("arguments")
            rules: dict[str, list[str]] = {}
            if args_node:
                args = [ch for ch in args_node.children if ch.is_named and ch.type == "argument"]
                if len(args) >= 2:
                    second = args[1]
                    cand = next((c for c in second.children if c.is_named), None)
                    if cand and cand.type == "array_creation_expression":
                        rules = _parse_rules_from_array_node(cand)

            line_no = _line(node)
            key = (line_no, "validator_make")
            if key in seen:
                continue
            seen.add(key)

            self.builder._facts.validations.append(
                ValidationUsage(
                    file_path=file_path,
                    method_name=method_name,
                    line_number=line_no,
                    validation_type="validator_make",
                    rules=rules,
                    form_request_class=None,
                ),
            )

    def extract_queries(self, file_path: str, method_name: str, body: str, line_num: int) -> None:
        """Extract database query patterns into QueryUsage facts."""
        seen: set[tuple[int, str, str | None]] = set()

        start_patterns: list[tuple[re.Pattern[str], str | None]] = [
            (re.compile(r"(?P<model>(?!DB\b)[A-Z]\w*)::(?P<meth>where|find|all|query|with|first|get|paginate|pluck|count|exists|create|update|delete)\s*\(", re.IGNORECASE), "model"),
            (re.compile(r"DB::(?P<meth>table|select|statement|raw)\s*\(", re.IGNORECASE), None),
        ]

        def _statement_slice(start_idx: int) -> str:
            semi = body.find(";", start_idx)
            if semi != -1:
                return body[start_idx : semi + 1]
            nl = body.find("\n", start_idx)
            if nl != -1:
                return body[start_idx : nl]
            return body[start_idx:]

        for pat, model_group in start_patterns:
            for m in pat.finditer(body):
                start = m.start()
                snippet = _statement_slice(start)

                before = body[:start].lower()
                in_loop = any(kw in before for kw in ["foreach", "for", "while", "@foreach"])

                chain = []
                if m.groupdict().get("meth"):
                    chain.append(m.group("meth"))
                chain.extend(re.findall(r"->\s*(\w+)\s*\(", snippet))

                method_chain = "->".join([c for c in chain if c])

                has_eager = any(x in method_chain.lower().split("->") for x in ["with", "load", "loadmissing"])
                is_raw = ("db::raw" in snippet.lower()) or any(x.lower().endswith("raw") for x in method_chain.split("->"))

                query_type = "select"
                chain_lower = method_chain.lower()
                if any(op in chain_lower for op in ["->insert", "->create", "->insertgetid", "->upsert"]):
                    query_type = "insert"
                elif any(op in chain_lower for op in ["->update", "->increment", "->decrement"]):
                    query_type = "update"
                elif any(op in chain_lower for op in ["->delete", "->destroy", "->forceDelete"]):
                    query_type = "delete"

                model = None
                if model_group == "model":
                    model = m.group("model")
                    if model:
                        model = model.strip()

                if not is_db and model in _NON_MODEL_FACADES:
                    continue

                line_no = line_num + body[:start].count("\n")

                key = (line_no, method_chain, model)
                if key in seen:
                    continue
                seen.add(key)

                chain_lower_set = {x.lower() for x in method_chain.split("->")}
                is_non_n_plus_one = (
                    bool(chain_lower_set & {"lockforupdate", "sharedlock", "wherein"})
                    or method_chain.lower().endswith("exists")
                    or method_chain.lower().endswith("doesntexist")
                )

                n_plus_one_risk = "none"
                n_plus_one_reason = None
                if in_loop and not has_eager and not is_non_n_plus_one:
                    n_plus_one_risk = "high"
                    n_plus_one_reason = "Query detected inside a loop context; consider eager loading."

                self.builder._facts.queries.append(
                    QueryUsage(
                        file_path=file_path,
                        line_number=line_no,
                        method_name=method_name,
                        model=model,
                        method_chain=method_chain,
                        query_type=query_type,
                        is_raw=is_raw,
                        has_eager_loading=has_eager,
                        n_plus_one_risk=n_plus_one_risk,
                        n_plus_one_reason=n_plus_one_reason,
                    ),
                )

    def extract_queries_ts(self, file_path: str, method_name: str, method_body_node, content: str, method_start_line: int) -> None:
        """Tree-sitter-based query extraction (primary)."""
        import tree_sitter

        if not self.builder._local.php_lang:
            return

        q = self.builder._get_query(
            self.builder._local.php_lang,
            """
            (scoped_call_expression) @scoped
            (member_call_expression) @member
            """,
        )
        cur = tree_sitter.QueryCursor(q)
        caps = self.get_caps_dict(cur.captures(method_body_node))

        def _is_in_loop(node) -> bool:
            loop_types = {"foreach_statement", "for_statement"}
            p = node.parent
            while p:
                if p.type in loop_types:
                    return True
                p = p.parent
            return False

        def _extract_chain(node) -> tuple[str | None, list[str], bool]:
            chain: list[str] = []
            is_db = False
            model = None

            n = node
            while n:
                if n.type == "member_call_expression":
                    name_node = n.child_by_field_name("name")
                    if name_node:
                        chain.append(content[name_node.start_byte:name_node.end_byte])
                    n = n.child_by_field_name("object")
                    continue
                if n.type == "scoped_call_expression":
                    name_node = n.child_by_field_name("name")
                    scope_node = n.child_by_field_name("scope")
                    if name_node:
                        chain.append(content[name_node.start_byte:name_node.end_byte])
                    if scope_node:
                        scope_txt = content[scope_node.start_byte:scope_node.end_byte]
                        if scope_txt == "DB":
                            is_db = True
                        else:
                            model = scope_txt
                    break
                break

            chain.reverse()
            return (model, chain, is_db)

        seen: set[tuple[int, str, str | None]] = set()
        interesting = {"where", "find", "all", "query", "with", "first", "get", "paginate", "pluck", "count", "exists", "create", "update", "delete", "insert", "save", "load", "loadMissing"}
        db_interest = {"table", "select", "statement", "raw"}
        terminal_methods = {"get", "first", "paginate", "pluck", "count", "exists", "find", "findorfail", "all", "create", "update", "delete", "insert", "save"}

        nodes: list = []
        nodes.extend(caps.get("scoped", []))
        nodes.extend(caps.get("member", []))
        for node in nodes:
            model, chain, is_db = _extract_chain(node)
            if not chain:
                continue
            if chain[-1].lower() not in terminal_methods:
                continue
            if not is_db and (model is None or model in _NON_MODEL_FACADES):
                continue
            first = chain[0]
            if is_db:
                if first not in db_interest:
                    continue
            else:
                if first not in interesting:
                    continue

            has_eager = any(x in {"with", "load", "loadMissing"} for x in chain)
            is_raw = is_db and ("raw" in chain)

            query_type = "select"
            chain_set = {x.lower() for x in chain}
            if chain_set & {"insert", "create", "insertgetid", "upsert"}:
                query_type = "insert"
            elif chain_set & {"update", "increment", "decrement"}:
                query_type = "update"
            elif chain_set & {"delete", "destroy"}:
                query_type = "delete"

            in_loop = _is_in_loop(node)
            n_plus_one_risk = "none"
            n_plus_one_reason = None
            is_non_n_plus_one = (
                bool(chain_set & {"lockforupdate", "sharedlock", "wherein"})
                or chain[-1].lower() in {"exists", "doesntexist"}
                or (is_db and first == "table" and chain[-1].lower() == "count")
            )
            if in_loop and not has_eager and not is_non_n_plus_one:
                n_plus_one_risk = "high"
                n_plus_one_reason = "Query detected inside a loop context; consider eager loading."

            line_no = method_start_line + content[method_body_node.start_byte:node.start_byte].count("\n")
            method_chain = "->".join(chain)
            key = (line_no, method_chain, model)
            if key in seen:
                continue
            seen.add(key)

            self.builder._facts.queries.append(
                QueryUsage(
                    file_path=file_path,
                    line_number=line_no,
                    method_name=method_name,
                    model=model,
                    method_chain=method_chain,
                    query_type=query_type,
                    is_raw=is_raw,
                    has_eager_loading=has_eager,
                    n_plus_one_risk=n_plus_one_risk,
                    n_plus_one_reason=n_plus_one_reason,
                ),
            )

    def extract_relation_accesses_ts(
        self,
        file_path: str,
        method_name: str,
        method_body_node,
        content: str,
        method_start_line: int,
        class_fqcn: str | None = None,
    ) -> None:
        """Tree-sitter-based relation access extraction for N+1 risk detection."""
        import tree_sitter

        if not self.builder._local.php_lang:
            return

        ignore_props = {
            "id",
            "name",
            "email",
            "created_at",
            "updated_at",
            "deleted_at",
            "pivot",
            "attributes",
        }
        queryish = {"get", "first", "count", "exists", "pluck", "paginate", "sum", "avg", "max", "min"}
        iter_methods = {"each", "map", "filter", "reject", "transform", "flatMap"}

        def _line(node) -> int:
            return method_start_line + content[method_body_node.start_byte:node.start_byte].count("\n")

        def _txt(node) -> str:
            return content[node.start_byte:node.end_byte]

        def _collect_member_accesses(body_node, var_txt: str, loop_kind: str):
            seen_local: set[tuple[int, str]] = set()
            stack = [body_node]
            while stack:
                n = stack.pop()
                if not getattr(n, "is_named", False):
                    continue

                if n.type == "member_access_expression":
                    obj = n.child_by_field_name("object")
                    name_node = n.child_by_field_name("name")
                    if obj and name_node and _txt(obj) == var_txt:
                        rel = _txt(name_node)
                        if rel and rel not in ignore_props:
                            ln = _line(n)
                            key = (ln, rel)
                            if key not in seen_local:
                                seen_local.add(key)
                                self.builder._facts.relation_accesses.append(
                                    RelationAccess(
                                        file_path=file_path,
                                        line_number=ln,
                                        method_name=method_name,
                                        class_fqcn=class_fqcn,
                                        base_var=var_txt,
                                        relation=rel,
                                        loop_kind=loop_kind,
                                        access_type="property",
                                    ),
                                )

                if n.type == "member_call_expression":
                    chain: list[str] = []
                    base = None
                    cur = n
                    while cur and cur.type == "member_call_expression":
                        name_node = cur.child_by_field_name("name")
                        if name_node:
                            chain.append(_txt(name_node))
                        obj = cur.child_by_field_name("object")
                        if obj is None:
                            break
                        if obj.type == "variable_name":
                            base = _txt(obj)
                            break
                        cur = obj

                    if base == var_txt and len(chain) >= 2:
                        chain_rev = list(reversed(chain))
                        if any(m in queryish for m in chain_rev[1:]):
                            rel = chain_rev[0]
                            if rel and rel not in ignore_props:
                                ln = _line(n)
                                key = (ln, rel)
                                if key not in seen_local:
                                    seen_local.add(key)
                                    self.builder._facts.relation_accesses.append(
                                        RelationAccess(
                                            file_path=file_path,
                                            line_number=ln,
                                            method_name=method_name,
                                            class_fqcn=class_fqcn,
                                            base_var=var_txt,
                                            relation=rel,
                                            loop_kind=loop_kind,
                                            access_type="method",
                                        ),
                                    )

                for ch in reversed(getattr(n, "children", []) or []):
                    if getattr(ch, "is_named", False):
                        stack.append(ch)

        # 1) foreach loops
        q_foreach = self.builder._get_query(self.builder._local.php_lang, "(foreach_statement) @foreach")
        cur = tree_sitter.QueryCursor(q_foreach)
        caps = self.get_caps_dict(cur.captures(method_body_node))
        for foreach_node in caps.get("foreach", []):
            body = foreach_node.child_by_field_name("body")
            if not body:
                body = next((c for c in foreach_node.children if getattr(c, "is_named", False) and c.type == "compound_statement"), None)
            if not body:
                continue

            var_txt = None
            named_children = [c for c in foreach_node.children if getattr(c, "is_named", False)]
            before_body = [
                c
                for c in named_children
                if not (body and c.type == body.type and c.start_byte == body.start_byte and c.end_byte == body.end_byte)
            ]
            if len(before_body) >= 2:
                cand = before_body[-1]
                if cand.type == "variable_name":
                    var_txt = _txt(cand)
                elif cand.type == "pair":
                    vs = [v for v in cand.children if getattr(v, "is_named", False) and v.type == "variable_name"]
                    if vs:
                        var_txt = _txt(vs[-1])

            if not var_txt:
                continue

            _collect_member_accesses(body, var_txt, "foreach")

        # 2) Collection higher-order iteration
        q_iter = self.builder._get_query(self.builder._local.php_lang, "(member_call_expression) @mcall")
        cur2 = tree_sitter.QueryCursor(q_iter)
        caps2 = self.get_caps_dict(cur2.captures(method_body_node))
        for call_node in caps2.get("mcall", []):
            name_node = call_node.child_by_field_name("name")
            if not name_node:
                continue
            mname = _txt(name_node)
            if mname not in iter_methods:
                continue

            args_node = call_node.child_by_field_name("arguments")
            if not args_node:
                continue

            closure = None
            for arg in args_node.children:
                if not getattr(arg, "is_named", False) or arg.type != "argument":
                    continue
                cand = next((c for c in arg.children if getattr(c, "is_named", False)), None)
                if cand and cand.type in {"anonymous_function", "arrow_function"}:
                    closure = cand
                    break

            if not closure:
                continue

            params_node = closure.child_by_field_name("parameters")
            body_node = closure.child_by_field_name("body")
            if not params_node or not body_node:
                continue

            first_param = next((c for c in params_node.children if getattr(c, "is_named", False) and c.type == "simple_parameter"), None)
            if not first_param:
                continue
            name_var = first_param.child_by_field_name("name")
            if not name_var:
                continue
            var_txt = _txt(name_var)
            if not var_txt:
                continue

            _collect_member_accesses(body_node, var_txt, f"collection_{mname}")

    def extract_assoc_arrays_ts(
        self,
        file_path: str,
        method_name: str,
        method_body_node,
        content: str,
        method_start_line: int,
        class_fqcn: str | None = None,
    ) -> None:
        """Tree-sitter-based associative array literal extraction (for DTO suggestions)."""
        import tree_sitter

        if not self.builder._local.php_lang:
            return

        q = self.builder._get_query(self.builder._local.php_lang, "(array_creation_expression) @arr")
        cur = tree_sitter.QueryCursor(q)
        caps = self.get_caps_dict(cur.captures(method_body_node))

        def _line(node) -> int:
            return method_start_line + content[method_body_node.start_byte:node.start_byte].count("\n")

        def _txt(node) -> str:
            return content[node.start_byte:node.end_byte]

        def _call_label(call) -> str | None:
            if call is None:
                return None
            if call.type == "member_call_expression":
                obj = call.child_by_field_name("object")
                name = call.child_by_field_name("name") or call.child_by_field_name("property")
                if name:
                    receiver = _txt(obj).strip() if obj else ""
                    return f"{receiver}->{_txt(name).strip()}" if receiver else f"->{_txt(name).strip()}"
            if call.type == "scoped_call_expression":
                scope = call.child_by_field_name("scope")
                name = call.child_by_field_name("name")
                if scope and name:
                    return f"{_txt(scope).strip()}::{_txt(name).strip()}"
            if call.type == "function_call_expression":
                function = call.child_by_field_name("function")
                if function:
                    return _txt(function).strip()
            return None

        def _argument_call(argument_node):
            arguments = getattr(argument_node, "parent", None)
            if arguments is None or arguments.type != "arguments":
                return None
            call = getattr(arguments, "parent", None)
            if call is not None and call.type in {
                "member_call_expression",
                "scoped_call_expression",
                "function_call_expression",
            }:
                return call
            return None

        def _consumer_calls(variable: str, after_byte: int) -> list[str]:
            if not variable:
                return []
            consumers: list[str] = []
            stack = [method_body_node]
            variable_re = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(variable)}(?![A-Za-z0-9_])")
            while stack:
                node = stack.pop()
                stack.extend(getattr(node, "children", []) or [])
                if node.type != "argument" or node.start_byte <= after_byte:
                    continue
                if not variable_re.search(_txt(node)):
                    continue
                label = _call_label(_argument_call(node))
                if label and label not in consumers:
                    consumers.append(label)
            return consumers[:8]

        seen: set[tuple[int, int, str, str | None]] = set()
        for arr in caps.get("arr", []):
            key_count = 0
            for init in arr.children:
                if not getattr(init, "is_named", False) or init.type != "array_element_initializer":
                    continue
                init_txt = _txt(init)
                if "=>" in init_txt:
                    key_count += 1

            if key_count <= 0:
                continue

            ln = _line(arr)
            used_as = "unknown"
            target = None
            consumer_calls: list[str] = []

            p = arr.parent
            if p and p.type == "assignment_expression":
                used_as = "assignment"
                left = p.child_by_field_name("left")
                if left and left.type == "variable_name":
                    target = _txt(left)
                    consumer_calls = _consumer_calls(target, arr.end_byte)
            elif p and p.type == "return_statement":
                used_as = "return"
                target = "return"
            elif p and p.type == "argument":
                used_as = "argument"
                args = p.parent
                call = args.parent if args else None
                if call and call.type in {"member_call_expression", "scoped_call_expression"}:
                    target = _call_label(call)
                elif call and call.type == "function_call_expression":
                    target = _call_label(call)

                if call and call.parent and call.parent.type == "return_statement":
                    used_as = "return"
                    target = target or "return"

            snippet = _txt(arr).strip().replace("\n", " ")
            if len(snippet) > 160:
                snippet = snippet[:157] + "..."

            key = (ln, key_count, used_as, target)
            if key in seen:
                continue
            seen.add(key)

            self.builder._facts.assoc_arrays.append(
                AssocArrayLiteral(
                    file_path=file_path,
                    line_number=ln,
                    method_name=method_name,
                    class_fqcn=class_fqcn,
                    key_count=key_count,
                    used_as=used_as,
                    target=target,
                    consumer_calls=consumer_calls,
                    snippet=snippet,
                ),
            )

    def extract_config_usages_ts(
        self,
        file_path: str,
        method_name: str,
        method_body_node,
        content: str,
        method_start_line: int,
        class_fqcn: str | None = None,
    ) -> None:
        """Tree-sitter-based config() call extraction (primary)."""
        import tree_sitter

        if not self.builder._local.php_lang:
            return

        q = self.builder._get_query(self.builder._local.php_lang, "(function_call_expression) @fn")
        cur = tree_sitter.QueryCursor(q)
        caps = self.get_caps_dict(cur.captures(method_body_node))

        loop_types = {"foreach_statement", "for_statement", "while_statement", "do_statement"}

        def _line(node) -> int:
            return method_start_line + content[method_body_node.start_byte:node.start_byte].count("\n")

        def _txt(node) -> str:
            return content[node.start_byte:node.end_byte]

        def _is_in_loop(node) -> bool:
            p = node.parent
            while p and p is not method_body_node:
                if p.type in loop_types:
                    return True
                p = p.parent
            return False

        seen: set[tuple[int, bool]] = set()
        for fn_call in caps.get("fn", []):
            fn_name = fn_call.child_by_field_name("function")
            if not fn_name:
                continue
            if _txt(fn_name) != "config":
                continue

            in_loop = _is_in_loop(fn_call)
            ln = _line(fn_call)
            key = (ln, in_loop)
            if key in seen:
                continue
            seen.add(key)

            snippet = _txt(fn_call).strip().replace("\n", " ")
            if len(snippet) > 160:
                snippet = snippet[:157] + "..."

            self.builder._facts.config_usages.append(
                ConfigUsage(
                    file_path=file_path,
                    line_number=ln,
                    method_name=method_name,
                    class_fqcn=class_fqcn,
                    in_loop=in_loop,
                    snippet=snippet,
                ),
            )

    def collect_duplicate_candidate_ts(self, file_path: str, start_line: int, end_line: int, body_node, content: str) -> None:
        """Token-window duplicate detection using Tree-sitter AST (primary)."""
        b = content.encode("utf-8", errors="ignore")

        tokens: list[str] = []
        lines: list[int] = []
        stack = [body_node]
        while stack:
            n = stack.pop()
            if n.child_count == 0:
                ln = (n.start_point.row + 1) if hasattr(n, "start_point") else start_line
                if n.is_named:
                    t = n.type
                    if t in {"name", "qualified_name", "variable_name"}:
                        tokens.append("ID")
                        lines.append(ln)
                    elif "string" in t:
                        tokens.append("STR")
                        lines.append(ln)
                    elif t in {"integer", "float"}:
                        tokens.append("NUM")
                        lines.append(ln)
                    else:
                        tokens.append(t)
                        lines.append(ln)
                else:
                    txt = b[n.start_byte:n.end_byte].decode("utf-8", errors="ignore").strip()
                    if txt:
                        tokens.append(txt)
                        lines.append(ln)
                continue

            for child in reversed(n.children):
                stack.append(child)

        token_count = len(tokens)
        chunk_size = int(getattr(self.builder, "_dup_chunk_size", 50))
        step = int(getattr(self.builder, "_dup_step", 25))
        if token_count < chunk_size or chunk_size <= 0 or step <= 0:
            return

        method_key = f"{file_path}:{start_line}:{end_line}"
        self.builder._dup_method_token_counts[method_key] = token_count
        self.builder._dup_method_file[method_key] = file_path

        snippet = content[body_node.start_byte:body_node.end_byte].strip()[:400]

        for i in range(0, token_count - chunk_size + 1, step):
            window = tokens[i : i + chunk_size]
            h = fast_hash_hex(" ".join(window), 16)
            ln0 = lines[i] if i < len(lines) else start_line
            ln1 = lines[i + chunk_size - 1] if (i + chunk_size - 1) < len(lines) else end_line
            with self.builder._lock:
                self.builder._token_hashes.setdefault(h, []).append((file_path, ln0, ln1, snippet, chunk_size, method_key, i))

    def collect_string_literals(self, file_path: str, content: str, lines: list[str]) -> None:
        """Collect string literals for enum candidate analysis with context."""
        fp_lc = (file_path or "").lower().replace("\\", "/")
        if "/enums/" in fp_lc:
            return
        if fp_lc.startswith("config/"):
            return

        string_pattern = re.compile(r"(['\"])(\w{2,20})\1")
        local_literals = {}

        for i, line in enumerate(lines):
            for match in string_pattern.finditer(line):
                value = match.group(2)
                context = None

                prefix = line[:match.start()].rstrip()
                assignment_match = re.search(r"\$([a-zA-Z0-9_]+)(?:->([a-zA-Z0-9_]+)|\[['\"]?([a-zA-Z0-9_]+)['\"]?\])?\s*=\s*$", prefix)
                if assignment_match:
                    context = assignment_match.group(2) or assignment_match.group(3) or assignment_match.group(1)

                if not context:
                    assoc_match = re.search(r"(['\"])([a-zA-Z0-9_]+)\1\s*=>\s*$", prefix)
                    if assoc_match:
                        context = assoc_match.group(2)

                if not context:
                    call_match = re.search(r"([a-zA-Z0-9_]+)\s*\(\s*(['\"])([a-zA-Z0-9_]+)\2\s*,\s*$", prefix)
                    if call_match:
                        method_name = call_match.group(1)
                        if method_name in ["where", "orWhere", "whereIn", "update", "create", "firstOrCreate"]:
                            context = call_match.group(3)

                if not context:
                    comparison_match = re.search(
                        r"(?:->([a-zA-Z0-9_]+)|\$([a-zA-Z0-9_]+)|\[['\"]?([a-zA-Z0-9_]+)['\"]?\])\s*(?:===|==|!==|!=)\s*$",
                        prefix,
                    )
                    if comparison_match:
                        context = comparison_match.group(1) or comparison_match.group(3) or comparison_match.group(2)

                rest = line[match.end():]
                if re.match(r"\s*=>", rest):
                    continue

                if value.lower() in ["id", "name", "email", "password", "created_at", "updated_at"]:
                    continue

                occurrence = StringOccurrence(
                    file_path=file_path,
                    line_number=i + 1,
                    context=context,
                )

                if value not in local_literals:
                    local_literals[value] = []
                local_literals[value].append(occurrence)

        if local_literals:
            with self.builder._lock:
                for value, occurrences in local_literals.items():
                    existing = next(
                        (l for l in self.builder._facts.string_literals if l.value == value),
                        None,
                    )
                    if existing:
                        existing.occurrences.extend(occurrences)
                    else:
                        self.builder._facts.string_literals.append(StringLiteral(
                            value=value,
                            occurrences=occurrences,
                        ))

    def collect_duplicate_candidate(self, file_path: str, start_line: int, end_line: int, code: str) -> None:
        """Collect token windows for duplication (fallback when Tree-sitter isn't available)."""
        if not code:
            return

        stripped = re.sub(r"/\\*.*?\\*/", "", code, flags=re.DOTALL)
        stripped = re.sub(r"//.*?$", "", stripped, flags=re.MULTILINE)
        stripped = re.sub(r"#.*?$", "", stripped, flags=re.MULTILINE)

        raw_tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*|\\d+|\"[^\"]*\"|'[^']*'|\\S", stripped)
        if not raw_tokens:
            return

        def _norm(tok: str) -> str:
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", tok):
                return "ID"
            if re.match(r"^\\d+$", tok):
                return "NUM"
            if (tok.startswith("'") and tok.endswith("'")) or (tok.startswith('"') and tok.endswith('"')):
                return "STR"
            return tok

        tokens = [_norm(t) for t in raw_tokens]
        token_count = len(tokens)
        chunk_size = int(getattr(self.builder, "_dup_chunk_size", 50))
        step = int(getattr(self.builder, "_dup_step", 25))
        if token_count < chunk_size or chunk_size <= 0 or step <= 0:
            return

        method_key = f"{file_path}:{start_line}:{end_line}"
        self.builder._dup_method_token_counts[method_key] = token_count
        self.builder._dup_method_file[method_key] = file_path

        snippet = re.sub(r"\\s+", " ", stripped).strip()[:400]

        for i in range(0, token_count - chunk_size + 1, step):
            window = tokens[i : i + chunk_size]
            h = fast_hash_hex(" ".join(window), 16)
            with self.builder._lock:
                self.builder._token_hashes.setdefault(h, []).append((file_path, start_line, end_line, snippet, chunk_size, method_key, i))
