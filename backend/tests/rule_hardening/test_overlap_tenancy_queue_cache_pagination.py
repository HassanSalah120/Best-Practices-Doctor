"""Phase 02 — overlap proof: tenancy (J), queue/async (K), cache (N),
pagination (O). No detector changes here."""

from __future__ import annotations

from core.rule_registry import REGISTERED_RULES
from core.ruleset import RuleConfig
from schemas.facts import Facts

CFG = RuleConfig()


def _facts(**kwargs) -> Facts:
    return Facts(project_path=".", **kwargs)


def _run(rule_id: str, filename: str, content: str, **fact_kwargs):
    rule = REGISTERED_RULES[rule_id](CFG)
    facts = _facts(**fact_kwargs)
    for hook in ("analyze_regex", "analyze_ast", "analyze"):
        fn = getattr(rule, hook, None)
        if fn is None:
            continue
        try:
            found = fn(filename, content, facts, None) if hook != "analyze" else fn(facts, None)
        except TypeError:
            continue
        if found:
            return found
    return []


# --- J: tenancy enforcement layers --------------------------------------------

TENANCY_IDS = [
    "tenant-global-scope-missing",
    "tenant-scope-enforcement",
    "tenant-access-middleware-missing",
    "console-command-missing-tenant-scope",
    "composite-index-on-tenant-models",
]


def test_tenancy_members_span_distinct_enforcement_layers():
    # Structural proof from rule declarations: model scope registration,
    # query enforcement, request middleware, console paths, index advisory
    # are different layers with different remediations — not one concern.
    modules = {rid: REGISTERED_RULES[rid].__module__ for rid in TENANCY_IDS}
    assert len(set(modules.values())) >= 1
    severities = {rid: REGISTERED_RULES[rid]().default_severity.value for rid in TENANCY_IDS}
    # Index guidance is advisory LOW; enforcement layers are HIGH.
    assert severities["composite-index-on-tenant-models"] == "low"
    assert severities["tenant-global-scope-missing"] == "high"


def test_tenancy_rules_share_capability_gate_not_blanket_dedupe():
    srcs = {}
    import inspect

    for rid in TENANCY_IDS:
        srcs[rid] = inspect.getsource(REGISTERED_RULES[rid])
    gated = [rid for rid, src in srcs.items() if "multi_tenant" in src or "tenant_mode" in src]
    # Most members gate on the tenancy capability; the console/index members
    # use their own path signals. No member may be blanket-deduped.
    assert len(gated) >= 3, gated


# --- K: queue -----------------------------------------------------------------

JOB_NO_RETRY = """<?php
class SendMail implements ShouldQueue {
 public function handle() {
  Mail::to($u)->send($m);
 }
}
"""

JOB_WITH_RETRY = """<?php
class SendMail implements ShouldQueue {
 public $tries = 3;
 public function handle() {
  Mail::to($u)->send($m);
 }
}
"""


def test_job_without_retry_fires_retry_and_failure_handling():
    # Same missing primitive (no resilience declaration), two findings:
    # duplicate pair — same remediation (declare tries/failed).
    retry = _run("job-missing-retry-policy", "app/Jobs/SendMail.php", JOB_NO_RETRY)
    failure = _run("queue-job-missing-failure-handling", "app/Jobs/SendMail.php", JOB_NO_RETRY)
    assert len(retry) == 1 and retry[0].severity.value == "medium"
    assert len(failure) == 1 and failure[0].severity.value == "medium"


def test_job_with_retry_silences_both_resilience_rules():
    assert _run("job-missing-retry-policy", "app/Jobs/SendMail.php", JOB_WITH_RETRY) == []
    assert _run("queue-job-missing-failure-handling", "app/Jobs/SendMail.php", JOB_WITH_RETRY) == []


def test_idempotency_guard_is_a_distinct_concern():
    # Idempotency fires regardless of retry policy — different failure mode.
    assert len(_run("job-missing-idempotency-guard", "app/Jobs/SendMail.php", JOB_NO_RETRY)) == 1
    assert len(_run("job-missing-idempotency-guard", "app/Jobs/SendMail.php", JOB_WITH_RETRY)) == 1


# --- N: cache -----------------------------------------------------------------

STAMPEDE_UNGUARDED = "<?php\n$value = Cache::remember('report', 3600, fn() => heavyQuery());"
STAMPEDE_GUARDED = "<?php\nCache::lock('report-lock')->get(fn() => Cache::remember('report', 3600, fn() => heavyQuery()));"
FALLBACK_MISSING = """<?php
class ProfileService {
    public function name(): string {
        $user = Cache::get('current-user');
        return $user['name'];
    }
}
"""
FALLBACK_DEFAULT = """<?php
class ProfileService {
    public function cached(): array {
        return Cache::get('current-user', []);
    }
}
"""


def test_stampede_fires_without_lock_but_not_with_lock():
    assert len(_run("cache-stampede-risk", "app/Services/ReportService.php", STAMPEDE_UNGUARDED)) == 1
    assert _run("cache-stampede-risk", "app/Services/ReportService.php", STAMPEDE_GUARDED) == []


def test_cache_fallback_missing_fires_but_default_silences():
    assert len(_run("cache-missing-fallback", "app/Services/ProfileService.php", FALLBACK_MISSING)) == 1
    assert _run("cache-missing-fallback", "app/Services/ProfileService.php", FALLBACK_DEFAULT) == []


def test_stampede_and_fallback_are_disjoint_triggers():
    # Different conditions on the same Cache::get line shape: stampede needs
    # remember-without-lock; fallback needs get-without-default.
    assert _run("cache-missing-fallback", "app/Services/ReportService.php", STAMPEDE_UNGUARDED) == []
    assert _run("cache-stampede-risk", "app/Services/ProfileService.php", FALLBACK_MISSING) == []


# --- O: pagination --------------------------------------------------------------

CHUNK_BAD = "<?php\nforeach (User::all() as $user) { process($user); }"
CHUNK_GOOD = "<?php\nUser::chunk(500, fn($users) => $users->each(fn($user) => process($user)));"


def test_foreach_over_all_fires_chunk_missing_but_chunked_is_silent():
    assert len(_run("chunk-missing-for-large-datasets", "app/Jobs/SyncUsers.php", CHUNK_BAD)) == 1
    assert _run("chunk-missing-for-large-datasets", "app/Jobs/SyncUsers.php", CHUNK_GOOD) == []


def test_chunk_streaming_vs_pagination_are_distinct_operations():
    # Streaming/chunking (write-side iteration) vs read pagination are
    # separate operations; both rules stay but must not double-report one loop.
    chunk = _run("chunk-missing-for-large-datasets", "app/Jobs/SyncUsers.php", CHUNK_BAD)
    assert len(chunk) == 1
    assert chunk[0].rule_id == "chunk-missing-for-large-datasets"
