"""
Raw Facts Schema - AST-level extraction only, no derived metrics.
This is the single source of truth for codebase structure.
"""
import hashlib
from enum import StrEnum

from pydantic import BaseModel, Field, PrivateAttr, field_validator


class FactStatus(StrEnum):
    """Fact presence or parser outcome status for evidence tracking (Q4.5)."""
    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"
    UNSUPPORTED = "unsupported"
    PARSER_ERROR = "parser_error"


class FactEvidence(BaseModel):
    """Location and diagnostic details for an extracted fact."""
    name: str
    status: FactStatus = FactStatus.UNKNOWN
    location: str = ""
    details: str = ""
    parser_error: str | None = None


class ClassInfo(BaseModel):
    """Extracted class information (raw AST data)."""
    name: str
    fqcn: str  # Fully qualified class name
    file_path: str
    file_hash: str  # SHA1 for stable identification
    namespace: str = ""

    # Relationships
    extends: str | None = None
    implements: list[str] = Field(default_factory=list)
    traits: list[str] = Field(default_factory=list)

    # Structure
    properties: list[str] = Field(default_factory=list)
    constants: list[str] = Field(default_factory=list)

    # Class modifiers
    is_abstract: bool = False
    is_final: bool = False

    # Position
    line_start: int = 0
    line_end: int = 0

    # Stable ID for deduplication across runs
    @property
    def node_id(self) -> str:
        return f"{self.fqcn}@{self.file_hash[:8]}"


class MethodInfo(BaseModel):
    """Extracted method information (raw AST data only)."""
    name: str
    class_name: str
    class_fqcn: str | None = None  # Prefer for disambiguation across namespaces
    file_path: str
    file_hash: str

    # Signature
    parameters: list[str] = Field(default_factory=list)
    return_type: str | None = None
    visibility: str = "public"  # public, protected, private
    is_static: bool = False
    is_abstract: bool = False

    # Position
    line_start: int = 0
    line_end: int = 0
    loc: int = 0  # Lines of code

    # Raw call sites (for derived analysis)
    call_sites: list[str] = Field(default_factory=list)
    instantiations: list[str] = Field(default_factory=list)  # new ClassName
    throws: list[str] = Field(default_factory=list)          # throw new ClassName

    # Raw imports used in method
    imports_used: list[str] = Field(default_factory=list)

    # Stable ID
    @property
    def method_fqn(self) -> str:
        cls = self.class_fqcn or self.class_name
        return f"{cls}::{self.name}"

    @property
    def node_id(self) -> str:
        return f"{self.method_fqn}@{self.file_hash[:8]}:{self.line_start}"


class RouteInfo(BaseModel):
    """Extracted route information."""
    method: str  # GET, POST, PUT, DELETE, etc.
    uri: str
    name: str | None = None

    # Controller binding
    controller: str | None = None
    action: str | None = None

    # Middleware
    middleware: list[str] = Field(default_factory=list)

    # Source
    file_path: str = ""
    line_number: int = 0

    # Source of truth
    source: str = "static"  # "static" (parsed) or "artisan" (route:list)


class ValidationUsage(BaseModel):
    """Detected validation call."""
    file_path: str
    line_number: int
    method_name: str = ""  # Which method contains this validation

    # Rules (field -> rule list)
    rules: dict[str, list[str]] = Field(default_factory=dict)

    # Type of validation
    validation_type: str = "inline"  # inline, form_request, validator_make
    form_request_class: str | None = None


class QueryUsage(BaseModel):
    """Detected Eloquent/DB query."""
    file_path: str
    line_number: int
    method_name: str = ""

    # Query details
    model: str | None = None
    method_chain: str = ""  # e.g., "where->orderBy->get"

    # Query type for distinguishing SELECT vs INSERT/UPDATE/DELETE
    query_type: str = "select"  # select, insert, update, delete, other

    # Flags
    is_raw: bool = False  # DB::raw or raw queries
    has_eager_loading: bool = False  # with(), load()

    # N+1 risk with confidence
    n_plus_one_risk: str = "none"  # none, low, medium, high
    n_plus_one_reason: str | None = None


class MigrationTableChange(BaseModel):
    """Detected Laravel migration table/column operation."""
    file_path: str
    line_number: int
    table_name: str
    operation: str  # create_table, alter_table, add_column, drop_column, rename_column, drop_table
    column_name: str | None = None
    column_type: str | None = None
    target_name: str | None = None
    snippet: str = ""
    guard_signals: list[str] = Field(default_factory=list)


class MigrationIndexDefinition(BaseModel):
    """Detected Laravel migration index definition."""
    file_path: str
    line_number: int
    table_name: str
    columns: list[str] = Field(default_factory=list)
    kind: str = "index"  # index, unique, primary, fulltext, spatial
    snippet: str = ""


class MigrationForeignKeyDefinition(BaseModel):
    """Detected Laravel migration foreign key definition."""
    file_path: str
    line_number: int
    table_name: str
    columns: list[str] = Field(default_factory=list)
    referenced_table: str | None = None
    referenced_columns: list[str] = Field(default_factory=list)
    via_constrained: bool = False
    snippet: str = ""


class ModelAttributeConfig(BaseModel):
    """Model attribute allow/deny list configuration."""
    file_path: str
    line_number: int
    model_name: str
    model_fqcn: str | None = None
    property_name: str  # hidden, visible, appends, casts
    values: list[str] = Field(default_factory=list)
    mapping: dict[str, str] = Field(default_factory=dict)
    snippet: str = ""


class BroadcastChannelDefinition(BaseModel):
    """Detected Laravel broadcast channel authorization callback."""
    file_path: str
    line_number: int
    channel_name: str
    parameters: list[str] = Field(default_factory=list)
    authorization_kind: str = "unknown"  # guarded, allow_all, deny_all, unknown
    has_user_parameter: bool = False
    has_authorization_logic: bool = False
    snippet: str = ""


class DuplicateBlock(BaseModel):
    """Detected duplicate code block."""
    hash: str  # Content hash for matching
    token_count: int = 0

    # All occurrences: (file, start_line, end_line)
    occurrences: list[tuple[str, int, int]] = Field(default_factory=list)

    # Sample of the duplicated code
    code_snippet: str = ""


class StringOccurrence(BaseModel):
    """Detailed occurrence of a string literal with context."""
    file_path: str
    line_number: int
    context: str | None = None  # e.g., variable name, array key, or method param name


class StringLiteral(BaseModel):
    """Tracked string literal for enum detection."""
    value: str
    occurrences: list[StringOccurrence] = Field(default_factory=list)

    # Heuristic: is this an enum candidate?
    is_enum_candidate: bool = False
    suggested_enum_name: str | None = None

    @field_validator("occurrences", mode="before")
    @classmethod
    def coerce_occurrences(cls, value):
        """Accept legacy `(file_path, line_number[, context])` tuples used in tests and fixtures."""
        if value is None:
            return []
        if not isinstance(value, list):
            return value

        normalized: list[object] = []
        for item in value:
            if isinstance(item, (StringOccurrence, dict)):
                normalized.append(item)
                continue
            if isinstance(item, (tuple, list)) and len(item) >= 2:
                normalized.append(
                    {
                        "file_path": str(item[0]),
                        "line_number": int(item[1]),
                        "context": str(item[2]) if len(item) >= 3 and item[2] is not None else None,
                    },
                )
                continue
            normalized.append(item)
        return normalized


class BladeQuery(BaseModel):
    """Query detected in Blade template."""
    file_path: str
    line_number: int
    query_snippet: str = ""


class BladeRawEcho(BaseModel):
    """Raw Blade echo usage `{!! ... !!}` (potential XSS if untrusted)."""
    file_path: str
    line_number: int
    expression: str = ""
    is_request_source: bool = False
    snippet: str = ""


class EnvUsage(BaseModel):
    """Direct `env()` access detected in PHP code."""
    file_path: str
    line_number: int
    snippet: str = ""


class ReactComponentInfo(BaseModel):
    """Extracted React component info."""
    name: str
    file_path: str
    file_hash: str

    # Type
    is_function_component: bool = True
    is_class_component: bool = False

    # Size
    line_start: int = 0
    line_end: int = 0
    loc: int = 0

    # Dependencies
    hooks_used: list[str] = Field(default_factory=list)
    imports: list[str] = Field(default_factory=list)

    # Inline logic detection (raw)
    has_api_calls: bool = False
    has_inline_state_logic: bool = False
    # Separation of concerns detection (raw — populated by Tree-sitter pass)
    has_inline_type_defs: bool = False       # type/interface declarations in the file
    inline_type_names: list[str] = Field(default_factory=list)
    has_inline_helper_fns: bool = False      # camelCase helper fns (non-hook, non-component)
    inline_helper_names: list[str] = Field(default_factory=list)


class RelationAccess(BaseModel):
    """Potential lazy-loaded relation access (for N+1 detection heuristics)."""
    file_path: str
    line_number: int
    method_name: str = ""
    class_fqcn: str | None = None

    base_var: str = ""   # e.g., "$user"
    relation: str = ""   # e.g., "posts"
    loop_kind: str = ""  # foreach, collection_each, collection_map, etc.
    access_type: str = "property"  # property|method


class AssocArrayLiteral(BaseModel):
    """Associative array literal detected in code (raw AST fact)."""
    file_path: str
    line_number: int
    method_name: str = ""
    class_fqcn: str | None = None

    key_count: int = 0
    used_as: str = ""  # assignment|argument|return|unknown
    target: str | None = None  # variable name or call name (best effort)
    # Calls that subsequently consume an assigned array variable. These are raw
    # structural facts; rules decide whether a call crosses a layer boundary.
    consumer_calls: list[str] = Field(default_factory=list)
    snippet: str = ""

class ConfigUsage(BaseModel):
    """`config()` call usage (raw)."""
    file_path: str
    line_number: int
    method_name: str = ""
    class_fqcn: str | None = None
    in_loop: bool = False
    snippet: str = ""


class UseImport(BaseModel):
    """Top-level PHP `use` import statement (raw AST fact)."""

    file_path: str
    line_number: int = 0

    # Fully-qualified import target, without a leading "\".
    fqcn: str

    # Optional alias (e.g., `use Foo\\Bar as Baz;` -> alias="Baz")
    alias: str | None = None

    # class|function|const (we currently only extract class-like imports)
    import_type: str = "class"


class FqcnReference(BaseModel):
    """Reference to a fully-qualified class name in PHP code (raw AST fact)."""

    file_path: str
    line_number: int

    # Normalized FQCN without a leading "\".
    fqcn: str

    # Optional raw text including leading "\" (when present).
    raw: str = ""

    # Best-effort classification (new|static_call|class_const|type|other)
    kind: str = "other"

    # Small code snippet for UX (kept short to avoid bloating facts).
    snippet: str = ""


class ClassConstAccess(BaseModel):
    """Reference to a class constant access expression (e.g. `Foo::class`) in PHP code (raw AST fact)."""

    file_path: str
    line_number: int

    # Raw expression text (kept short).
    expression: str = ""


class ProjectContext(BaseModel):
    """Derived project-level context signals used to reduce false positives."""

    tenant_mode: str = "unknown"  # tenant | non_tenant | unknown
    tenant_signals: list[str] = Field(default_factory=list)

    # Project/business context (what the project is).
    # Canonical fields (v2 context schema).
    project_type: str = "unknown"
    architecture_style: str = "unknown"
    capabilities: dict[str, dict[str, object]] = Field(default_factory=dict)
    team_expectations: dict[str, dict[str, object]] = Field(default_factory=dict)
    auto_detected_context: dict[str, object] = Field(default_factory=dict)

    # Backwards-compatible field names used by existing rules/UI.
    project_business_context: str = "unknown"
    project_business_signals: list[str] = Field(default_factory=list)
    project_business_confidence: float = 0.0
    project_business_confidence_kind: str = "unknown"  # structural | heuristic | unknown
    project_business_source: str = "default"  # explicit | detected | default

    backend_framework: str = "unknown"  # laravel | php | unknown
    backend_architecture_profile: str = "unknown"  # mvc | layered | modular | api-first | unknown
    backend_profile_signals: list[str] = Field(default_factory=list)
    backend_profile_confidence: float = 0.0
    backend_profile_confidence_kind: str = "unknown"  # structural | heuristic | unknown
    backend_profile_source: str = "default"  # explicit | detected | default
    backend_profile_debug: dict[str, object] = Field(default_factory=dict)

    # Backwards-compatible coarse bucket used by older rules/tests.
    backend_structure_mode: str = "unknown"  # layered | mvc | unknown
    backend_layers: list[str] = Field(default_factory=list)

    # Technical capabilities and team standards.
    # Shape:
    #   {"multi_tenant": {"enabled": true, "confidence": 0.91, "source": "detected", "evidence": [...]}, ...}
    backend_capabilities: dict[str, dict[str, object]] = Field(default_factory=dict)
    backend_team_expectations: dict[str, dict[str, object]] = Field(default_factory=dict)
    context_resolution_signals: list[str] = Field(default_factory=list)
    context_matrix_version: int | None = None

    react_structure_mode: str = "unknown"  # feature-first | category-based | hybrid | unknown
    react_shared_roots: list[str] = Field(default_factory=list)

    has_i18n: bool = False
    i18n_helpers: list[str] = Field(default_factory=list)

    custom_head_wrappers: list[str] = Field(default_factory=list)
    auth_flow_paths: list[str] = Field(default_factory=list)
    shared_infra_roots: list[str] = Field(default_factory=list)

    def backend_debug_payload(self) -> dict[str, object]:
        """Structured backend profile debug payload for reports and rule metadata."""
        return {
            "backend_framework": self.backend_framework,
            "project_type": self.project_type,
            "architecture_style": self.architecture_style,
            "capabilities": dict(self.capabilities),
            "team_expectations": dict(self.team_expectations),
            "auto_detected_context": dict(self.auto_detected_context),
            "project_business_context": self.project_business_context,
            "project_business_signals": list(self.project_business_signals),
            "project_business_confidence": self.project_business_confidence,
            "project_business_confidence_kind": self.project_business_confidence_kind,
            "project_business_source": self.project_business_source,
            "architecture_profile": self.backend_architecture_profile,
            "profile_confidence": self.backend_profile_confidence,
            "profile_confidence_kind": self.backend_profile_confidence_kind,
            "profile_source": self.backend_profile_source,
            "profile_signals": list(self.backend_profile_signals),
            "profile_debug": dict(self.backend_profile_debug),
            "backend_structure_mode": self.backend_structure_mode,
            "backend_layers": list(self.backend_layers),
            "backend_capabilities": dict(self.backend_capabilities),
            "backend_team_expectations": dict(self.backend_team_expectations),
            "context_resolution_signals": list(self.context_resolution_signals),
            "context_matrix_version": self.context_matrix_version,
        }


class Facts(BaseModel):
    """
    Normalized representation of the entire codebase.
    Contains ONLY raw AST facts - no derived metrics.
    Rules read from this, never parse files directly.
    """
    project_path: str
    scan_id: str = ""
    # Technical framework classification from ProjectDetector. This is kept
    # separate from project_context.project_type, which describes business use.
    framework_project_type: str = ""
    npm_packages: dict[str, str] = Field(default_factory=dict)

    # --- Quality Gate / Project-level signals ---
    # These are raw structural facts about the repository layout (not derived metrics).
    has_tests: bool = False
    test_files_count: int = 0
    test_files: list[str] = Field(default_factory=list)

    # All files scanned (relative paths)
    files: list[str] = Field(default_factory=list)
    file_hashes: dict[str, str] = Field(default_factory=dict)  # path -> hash
    analysis_stats: dict[str, object] = Field(default_factory=dict)
    project_context: ProjectContext = Field(default_factory=ProjectContext)

    # --- PHP File Metadata ---
    # Namespace per PHP file (relative path -> namespace string without leading "\"), if present.
    php_namespaces: dict[str, str] = Field(default_factory=dict)
    # Top-level `use` imports per file.
    use_imports: list[UseImport] = Field(default_factory=list)
    # Fully-qualified class references found in code (e.g., `new \\App\\...`, `\\App\\...::class`).
    fqcn_references: list[FqcnReference] = Field(default_factory=list)
    # Class constant access expressions found in code (e.g., `Foo::class`, `App\\Foo::class`).
    # This is important for Laravel container binding maps in service providers.
    class_const_accesses: list[ClassConstAccess] = Field(default_factory=list)

    # --- PHP Classes by Type ---
    classes: list[ClassInfo] = Field(default_factory=list)
    controllers: list[ClassInfo] = Field(default_factory=list)
    models: list[ClassInfo] = Field(default_factory=list)
    services: list[ClassInfo] = Field(default_factory=list)
    form_requests: list[ClassInfo] = Field(default_factory=list)
    enums: list[ClassInfo] = Field(default_factory=list)
    contracts: list[ClassInfo] = Field(default_factory=list)  # Interfaces
    repositories: list[ClassInfo] = Field(default_factory=list)
    exceptions: list[ClassInfo] = Field(default_factory=list)
    middleware: list[ClassInfo] = Field(default_factory=list)
    jobs: list[ClassInfo] = Field(default_factory=list)
    events: list[ClassInfo] = Field(default_factory=list)
    listeners: list[ClassInfo] = Field(default_factory=list)
    notifications: list[ClassInfo] = Field(default_factory=list)
    mailables: list[ClassInfo] = Field(default_factory=list)
    observers: list[ClassInfo] = Field(default_factory=list)
    policies: list[ClassInfo] = Field(default_factory=list)
    commands: list[ClassInfo] = Field(default_factory=list)

    # All methods flattened
    methods: list[MethodInfo] = Field(default_factory=list)

    # --- Routing ---
    routes: list[RouteInfo] = Field(default_factory=list)

    # --- Validation ---
    validations: list[ValidationUsage] = Field(default_factory=list)

    # --- Database Queries ---
    queries: list[QueryUsage] = Field(default_factory=list)

    # --- Laravel Migrations / Models / Broadcast ---
    migration_table_changes: list[MigrationTableChange] = Field(default_factory=list)
    migration_indexes: list[MigrationIndexDefinition] = Field(default_factory=list)
    migration_foreign_keys: list[MigrationForeignKeyDefinition] = Field(default_factory=list)
    model_attribute_configs: list[ModelAttributeConfig] = Field(default_factory=list)
    broadcast_channels: list[BroadcastChannelDefinition] = Field(default_factory=list)

    # --- Duplication ---
    duplicates: list[DuplicateBlock] = Field(default_factory=list)

    # --- String Literals (for enum detection) ---
    string_literals: list[StringLiteral] = Field(default_factory=list)

    # --- Blade ---
    blade_files: list[str] = Field(default_factory=list)
    blade_queries: list[BladeQuery] = Field(default_factory=list)
    blade_raw_echos: list[BladeRawEcho] = Field(default_factory=list)

    # --- Config / Environment ---
    env_usages: list[EnvUsage] = Field(default_factory=list)

    # --- React/Inertia ---
    react_components: list[ReactComponentInfo] = Field(default_factory=list)

    # --- Eloquent / Layering Heuristics ---
    relation_accesses: list[RelationAccess] = Field(default_factory=list)
    assoc_arrays: list[AssocArrayLiteral] = Field(default_factory=list)
    config_usages: list[ConfigUsage] = Field(default_factory=list)

    # --- Fact Status & Evidence (Q4.5) ---
    fact_statuses: dict[str, FactStatus] = Field(default_factory=dict)
    fact_evidence: dict[str, FactEvidence] = Field(default_factory=dict)
    parse_errors: list[str] = Field(default_factory=list)

    def set_fact_status(
        self,
        name: str,
        status: FactStatus,
        location: str = "",
        details: str = "",
        parser_error: str | None = None,
    ) -> None:
        """Record the presence, absence, unknown, or error status of a domain fact (Q4.5)."""
        self.fact_statuses[name] = status
        self.fact_evidence[name] = FactEvidence(
            name=name,
            status=status,
            location=location,
            details=details,
            parser_error=parser_error,
        )
        if parser_error and parser_error not in self.parse_errors:
            self.parse_errors.append(parser_error)

    def get_fact_status(self, name: str) -> FactStatus:
        """Get the status of a domain fact, defaulting to UNKNOWN."""
        return self.fact_statuses.get(name, FactStatus.UNKNOWN)

    # Private cached indexes (not part of the serialized Facts schema)
    _call_graph_index: object | None = PrivateAttr(default=None)
    _dependency_graph: object | None = PrivateAttr(default=None)
    _coverage: object | None = PrivateAttr(default=None)
    _duplication: object | None = PrivateAttr(default=None)
    _frontend_symbol_graph: object | None = PrivateAttr(default=None)

    def get_file_hash(self, path: str) -> str:
        """Get or compute file hash."""
        if path in self.file_hashes:
            return self.file_hashes[path]
        return ""


def compute_file_hash(content: bytes) -> str:
    """Compute SHA1 hash for file content."""
    return hashlib.sha1(content).hexdigest()
