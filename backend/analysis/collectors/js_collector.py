"""JavaScript and TypeScript/React facts collector."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import TYPE_CHECKING

from core.path_utils import normalize_rel_path
from core.source_store import read_text_cached
from schemas.facts import ReactComponentInfo

if TYPE_CHECKING:
    from analysis.facts_builder import FactsBuilder

logger = logging.getLogger(__name__)


class JsCollector:
    """Collects facts from JavaScript and TypeScript/React files."""

    def __init__(self, builder: FactsBuilder) -> None:
        self.builder = builder

    def process_file(self, file_path: Path) -> None:
        """Process JavaScript/React file and extract facts."""
        from analysis.facts_builder import _TREE_SITTER_NATIVE_LOCK

        try:
            content = read_text_cached(
                file_path,
                max_size_bytes=self.builder._max_scan_bytes(file_path),
            )
            file_hash = self.builder._get_file_hash(content)
            rel_path = normalize_rel_path(str(file_path.relative_to(self.builder.project_path)))

            self.builder._register_source_file(rel_path, file_hash)

            # Tree-sitter is primary for JS structure when available.
            ast_usable = False
            ast_components = 0
            ext = file_path.suffix.lower().lstrip(".")
            with _TREE_SITTER_NATIVE_LOCK:
                js_parser, js_lang = self.builder._get_treesitter_js(ext)
                if js_parser and js_lang:
                    try:
                        self.builder._increment_analysis_stat("js_ast_attempted_files")
                        ast_usable, ast_components = self.parse_react_treesitter(
                            rel_path,
                            content,
                            file_hash,
                            js_parser,
                            js_lang,
                        )
                    except Exception as e:
                        logger.warning(f"Tree-sitter JS parsing failed for {rel_path}: {e}")
                        self.builder._increment_analysis_stat("js_ast_failures")
                        self.builder._append_analysis_sample(
                            "parse_error_samples",
                            {"language": "javascript", "file": rel_path, "error": str(e)},
                        )

            if not ast_usable:
                # Fallback: regex-based parsing (allowed fallback).
                self.builder._increment_analysis_stat("js_regex_fallback_files")
                self.parse_react_basic(rel_path, content, file_hash)
            else:
                self.builder._increment_analysis_stat("js_ast_parsed_files")
                if ast_components:
                    self.builder._increment_analysis_stat("js_ast_component_files")

            # Build lightweight frontend symbol graph for cross-file hook/import analysis.
            self.collect_frontend_symbol_graph(rel_path, content)

        except Exception as e:
            logger.warning(f"Error processing {file_path}: {e}")
            with self.builder._lock:
                self.builder.progress.errors.append(f"{file_path}: {e}")

    def parse_react_treesitter(
        self,
        file_path: str,
        content: str,
        file_hash: str,
        parser,
        lang,
    ) -> tuple[bool, int]:
        """Tree-sitter-based React component parsing (JS/JSX/TS/TSX)."""
        import tree_sitter

        tree = parser.parse(content.encode("utf-8", errors="ignore"))
        root = tree.root_node
        if bool(getattr(root, "has_error", False)):
            self.builder._increment_analysis_stat("js_ast_error_files")
            self.builder._append_analysis_sample(
                "parse_error_samples",
                {"language": "javascript", "file": file_path, "error": "tree-sitter reported syntax errors"},
            )
        imports = sorted(
            {
                *re.findall(r"^\s*import\s+.*?\s+from\s+['\"]([^'\"]+)['\"]", content, flags=re.MULTILINE),
                *re.findall(r"\bimport\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", content),
            },
        )

        # Function components: function Declaration / export function
        q = self.builder._get_query(
            lang,
            """
            (function_declaration) @fn
            (variable_declarator value: (arrow_function)) @var
            (variable_declarator value: (call_expression)) @wrapped
            (class_declaration) @class
            """,
        )
        cur = tree_sitter.QueryCursor(q)
        caps = self.builder._get_caps_dict(cur.captures(root))

        # Build candidates from captures
        candidates: list[tuple[str, tree_sitter.Node, bool]] = []

        for node in caps.get("fn", []):
            name_node = node.child_by_field_name("name")
            if not name_node:
                continue
            name = content[name_node.start_byte:name_node.end_byte]
            if name and name[0].isupper():
                candidates.append((name, node, False))

        for decl in caps.get("var", []):
            name_node = decl.child_by_field_name("name")
            value_node = decl.child_by_field_name("value")
            if not name_node or not value_node:
                continue
            name = content[name_node.start_byte:name_node.end_byte]
            if name and name[0].isupper():
                # Use the value node for body/LOC, but keep declarator for start line.
                candidates.append((name, decl, False))

        for decl in caps.get("wrapped", []):
            name_node = decl.child_by_field_name("name")
            if not name_node:
                continue
            name = content[name_node.start_byte:name_node.end_byte]
            if name and name[0].isupper():
                candidates.append((name, decl, False))

        for node in caps.get("class", []):
            name_node = node.child_by_field_name("name")
            if not name_node:
                continue
            name = content[name_node.start_byte:name_node.end_byte]
            header = content[node.start_byte : min(node.end_byte, node.start_byte + 500)]
            if name and name[0].isupper() and re.search(
                r"\bextends\s+(?:React\s*\.\s*)?(?:Pure)?Component\b",
                header,
            ):
                candidates.append((name, node, True))

        def contains_render_output(node: tree_sitter.Node, body_text: str) -> bool:
            stack = [node]
            while stack:
                current = stack.pop()
                if current.type in {"jsx_element", "jsx_self_closing_element", "jsx_fragment"}:
                    return True
                stack.extend(current.children)
            return bool(re.search(r"\b(?:React\s*\.\s*)?createElement\s*\(|\b(?:jsx|jsxs)\s*\(", body_text))

        seen: set[tuple[str, int]] = set()
        extracted = 0
        components_in_file: list[ReactComponentInfo] = []
        for name, node, is_class_component in candidates:
            value_node = node
            if node.type == "variable_declarator":
                value_node = node.child_by_field_name("value") or node

            line_start = node.start_point.row + 1
            if (name, line_start) in seen:
                continue
            seen.add((name, line_start))

            line_end = value_node.end_point.row + 1
            body_text = content[value_node.start_byte:value_node.end_byte]
            if not contains_render_output(value_node, body_text):
                continue

            has_api_calls = any(p in body_text for p in ["fetch(", "axios.", "useSWR", "useQuery"])
            state_count = body_text.count("useState")
            effect_count = body_text.count("useEffect")
            has_inline_logic = state_count > 3 or effect_count > 2
            hooks_used = sorted(set(re.findall(r"\b(use[A-Z][A-Za-z0-9_]*)\s*\(", body_text)))

            comp = ReactComponentInfo(
                name=name,
                file_path=file_path,
                file_hash=file_hash,
                is_function_component=not is_class_component,
                is_class_component=is_class_component,
                line_start=line_start,
                line_end=line_end,
                loc=line_end - line_start + 1,
                hooks_used=hooks_used,
                imports=imports,
                has_api_calls=has_api_calls,
                has_inline_state_logic=has_inline_logic,
            )
            with self.builder._lock:
                self.builder._facts.react_components.append(comp)
            components_in_file.append(comp)
            extracted += 1

        # File-level SRP checks
        if components_in_file:
            try:
                # 1. Type / Interface declarations
                type_names: list[str] = []
                for q_str in [
                    "(type_alias_declaration name: (type_identifier) @tname)",
                    "(interface_declaration name: (type_identifier) @tname)",
                ]:
                    try:
                        tq = self.builder._get_query(lang, q_str)
                        tcur = tree_sitter.QueryCursor(tq)
                        tcaps = self.builder._get_caps_dict(tcur.captures(root))
                        for n in tcaps.get("tname", []):
                            raw = content[n.start_byte:n.end_byte]
                            if raw and raw[0].isupper() and raw not in type_names:
                                type_names.append(raw)
                    except Exception:
                        pass

                # 2. Helper function declarations
                helper_names: list[str] = []
                helper_q_strs = [
                    "(function_declaration name: (identifier) @fname)",
                    "(variable_declarator name: (identifier) @vname value: (arrow_function))",
                ]
                for q_str in helper_q_strs:
                    try:
                        hq = self.builder._get_query(lang, q_str)
                        hcur = tree_sitter.QueryCursor(hq)
                        hcaps = self.builder._get_caps_dict(hcur.captures(root))
                        cap_key = "fname" if "fname" in hcaps else "vname"
                        for n in hcaps.get(cap_key, []):
                            raw = content[n.start_byte:n.end_byte]
                            if not raw:
                                continue
                            if raw[0].isupper():
                                continue
                            if raw.startswith("use"):
                                continue
                            if raw in {"memo", "forwardRef", "createContext", "lazy"}:
                                continue
                            if raw not in helper_names:
                                helper_names.append(raw)
                    except Exception:
                        pass

                if type_names or helper_names:
                    for comp in components_in_file:
                        if type_names:
                            comp.has_inline_type_defs = True
                            comp.inline_type_names = list(type_names)
                        if helper_names:
                            comp.has_inline_helper_fns = True
                            comp.inline_helper_names = list(helper_names)
            except Exception:
                pass

        if extracted == 0 and root.has_error:
            return False, 0
        return True, extracted

    def parse_react_basic(self, file_path: str, content: str, file_hash: str) -> None:
        """Basic regex-based React component parsing."""
        imports = sorted(
            {
                *re.findall(r"^\s*import\s+.*?\s+from\s+['\"]([^'\"]+)['\"]", content, flags=re.MULTILINE),
                *re.findall(r"\bimport\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", content),
            },
        )

        component_patterns = [
            re.compile(r"export\s+(?:default\s+)?function\s+(\w+)\s*\("),
            re.compile(r"export\s+(?:default\s+)?const\s+(\w+)\s*="),
            re.compile(r"function\s+([A-Z]\w+)\s*\("),
        ]

        for pattern in component_patterns:
            for match in pattern.finditer(content):
                name = match.group(1)
                if not name[0].isupper():
                    continue

                line_start = content[:match.start()].count("\n") + 1
                remaining = content[match.end():]
                brace_count = 0
                line_end = line_start

                for i, char in enumerate(remaining):
                    if char == "{":
                        brace_count += 1
                    elif char == "}":
                        brace_count -= 1
                        if brace_count == 0:
                            line_end = line_start + remaining[:i].count("\n")
                            break

                component_body = content[match.start():match.end() + i] if brace_count == 0 else content[match.start():]

                has_api_calls = any(p in component_body for p in [
                    "fetch(", "axios.", "useSWR", "useQuery",
                ])

                state_count = component_body.count("useState")
                effect_count = component_body.count("useEffect")
                has_inline_logic = state_count > 3 or effect_count > 2
                hooks_used = sorted(set(re.findall(r"\b(use[A-Z][A-Za-z0-9_]*)\s*\(", component_body)))

                component = ReactComponentInfo(
                    name=name,
                    file_path=file_path,
                    file_hash=file_hash,
                    line_start=line_start,
                    line_end=line_end,
                    loc=line_end - line_start + 1,
                    hooks_used=hooks_used,
                    has_api_calls=has_api_calls,
                    has_inline_state_logic=has_inline_logic,
                    imports=imports,
                )

                with self.builder._lock:
                    self.builder._facts.react_components.append(component)

    def collect_frontend_symbol_graph(self, file_path: str, content: str) -> None:
        """Collect per-file import/hook graph for React/TS code."""
        graph = getattr(self.builder._facts, "_frontend_symbol_graph", None)
        if not isinstance(graph, dict):
            graph = {"files": {}, "edges": []}

        import_from = re.findall(r"^\s*import\s+.*?\s+from\s+['\"]([^'\"]+)['\"]", content, flags=re.MULTILINE)
        import_dyn = re.findall(r"\bimport\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", content)
        imports = sorted({*import_from, *import_dyn})

        hooks = sorted(set(re.findall(r"\b(use[A-Z][A-Za-z0-9_]*)\s*\(", content)))

        comps = []
        with self.builder._lock:
            current_components = list(self.builder._facts.react_components)

        for c in current_components:
            if c.file_path != file_path:
                continue
            comps.append({"name": c.name, "hooks": sorted(set(c.hooks_used or []))})

        with self.builder._lock:
            files_map = graph.get("files", {})
            files_map[file_path] = {
                "imports": imports,
                "hooks": hooks,
                "components": comps,
            }
            graph["files"] = files_map

        edges = graph.get("edges")
        if not isinstance(edges, list):
            edges = []
        existing = {(str(e.get("from", "")), str(e.get("to", ""))) for e in edges if isinstance(e, dict)}
        for imp in imports:
            key = (file_path, imp)
            if key in existing:
                continue
            existing.add(key)
            edges.append({"from": file_path, "to": imp, "type": "import"})
        graph["edges"] = edges

        self.builder._facts._frontend_symbol_graph = graph
