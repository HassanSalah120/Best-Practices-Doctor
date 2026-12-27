"""
Regression Test Suite for Disposition Ledger Section 5

Tests all 10 calibrated rules:
1. array-unpacking-in-loop
2. cache-missing-fallback
3. eager-loading
4. missing-index-on-lookup-columns
5. inline-prop-object-array
6. missing-usememo-for-expensive-calc
7. inertia-reload-without-only
8. react-no-array-index-key
9. canonical-missing-or-invalid
10. robots-directive-risk
"""

from pathlib import Path
import pytest

from core.rule_engine import RuleConfig
from schemas.facts import Facts, ProjectContext, MigrationTableChange, QueryUsage
from rules.php.array_unpacking_in_loop import ArrayUnpackingInLoopRule
from rules.laravel.cache_missing_fallback import CacheMissingFallbackRule
from rules.laravel.eager_loading import EagerLoadingRule
from rules.laravel.missing_index_on_lookup_columns import MissingIndexOnLookupColumnsRule
from rules.react.advanced_frontend_props import InlinePropObjectArrayRule
from rules.react.missing_usememo_for_expensive_calc import MissingUseMemoForExpensiveCalcRule
from rules.react.inertia_reload_without_only import InertiaReloadWithoutOnlyRule
from rules.react.no_array_index_key import NoArrayIndexKeyRule
from rules.react.react_seo_expansion_rules import (
    CanonicalMissingOrInvalidRule,
    RobotsDirectiveRiskRule,
)


def _facts(project_path: str = ".") -> Facts:
    return Facts(
        project_path=project_path,
        project_context=ProjectContext(
            project_type="public_website_with_dashboard",
            capabilities={"mixed_public_dashboard": {"enabled": True}},
        ),
    )


# ==============================================================================
# 1. array-unpacking-in-loop
# ==============================================================================
def test_array_unpacking_in_loop_positive():
    rule = ArrayUnpackingInLoopRule(RuleConfig())
    code = """<?php
foreach ($batches as $batch) {
    $all = array_merge($all, $batch);
}
"""
    findings = rule.analyze_regex("app/Services/Aggregator.php", code, _facts())
    assert len(findings) == 1
    assert findings[0].rule_id == "array-unpacking-in-loop"


def test_array_unpacking_in_loop_negative_ledger():
    rule = ArrayUnpackingInLoopRule(RuleConfig())
    # Ledger #1: Dictionary key assignment
    code1 = """<?php
foreach ($features as $key => $def) {
    $catalog[$key] = array_merge($def, $overrides);
}
"""
    assert rule.analyze_regex("app/Services/ClinicFeatureCatalog.php", code1, _facts()) == []

    # Ledger #2: Appending to list with spread syntax
    code2 = """<?php
foreach ($entries as $entry) {
    $issues[] = ['severity' => 'error', ...$entry->details];
}
"""
    assert rule.analyze_regex("app/Services/FhirImportService.php", code2, _facts()) == []


# ==============================================================================
# 2. cache-missing-fallback
# ==============================================================================
def test_cache_missing_fallback_positive():
    rule = CacheMissingFallbackRule(RuleConfig())
    code = """<?php
class Service {
    public function getUser() {
        return Cache::get('user_data');
    }
}
"""
    findings = rule.analyze_ast("app/Services/UserService.php", code, _facts())
    assert len(findings) >= 1
    assert findings[0].rule_id == "cache-missing-fallback"


def test_cache_missing_fallback_negative_ledger():
    rule = CacheMissingFallbackRule(RuleConfig())
    # Ledger #3: Safe identity comparison
    code1 = """<?php
class BackupRepo {
    public function isLocked($backupId): bool {
        return null !== Cache::get("backup_lock_{$backupId}");
    }
}
"""
    assert rule.analyze_ast("app/Repositories/BackupRepository.php", code1, _facts()) == []

    # Ledger #4: Typed nullable signature and try/catch caller
    code2 = """<?php
class MetricsService {
    public function getMetric(string $key): ?int {
        try {
            return Cache::get("metric_{$key}");
        } catch (Throwable $e) {
            return 0;
        }
    }
}
"""
    assert rule.analyze_ast("app/Services/MetricsService.php", code2, _facts()) == []


# ==============================================================================
# 3. eager-loading
# ==============================================================================
def test_eager_loading_positive():
    rule = EagerLoadingRule(RuleConfig())
    facts = _facts()
    facts.queries = [
        QueryUsage(
            file_path="app/Http/Controllers/PostController.php",
            line_number=42,
            model="Post",
            method_chain="where->get",
            query_type="select",
            has_eager_loading=False,
            n_plus_one_risk="high",
        )
    ]
    findings = rule.analyze(facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "eager-loading"


def test_eager_loading_negative_ledger():
    rule = EagerLoadingRule(RuleConfig())
    facts = _facts()
    # Ledger #5, #7, #13: Facades (File/Storage/DB transaction lock)
    facts.queries = [
        QueryUsage(
            file_path="app/Services/StorageService.php",
            line_number=50,
            model="File",
            method_chain="cleanDirectory",
            query_type="select",
            has_eager_loading=False,
            n_plus_one_risk="high",
        ),
        QueryUsage(
            file_path="app/Actions/ProcessAction.php",
            line_number=80,
            model="DB",
            method_chain="table->where->lockForUpdate->first",
            query_type="select",
            has_eager_loading=False,
            n_plus_one_risk="high",
        ),
    ]
    assert rule.analyze(facts) == []


# ==============================================================================
# 4. missing-index-on-lookup-columns
# ==============================================================================
def test_missing_index_on_lookup_columns_positive():
    rule = MissingIndexOnLookupColumnsRule(RuleConfig())
    facts = _facts()
    facts.migration_table_changes = [
        MigrationTableChange(
            file_path="database/migrations/2024_01_01_create_orders_table.php",
            line_number=20,
            table_name="orders",
            operation="add_column",
            column_name="user_id",
            column_type="foreignId",
            snippet="$table->foreignId('user_id');",
        )
    ]
    findings = rule.analyze(facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "missing-index-on-lookup-columns"


def test_missing_index_on_lookup_columns_negative_ledger():
    rule = MissingIndexOnLookupColumnsRule(RuleConfig())
    facts = _facts()
    # Ledger #26, #27: External coding identifier and non-auth contact email
    facts.migration_table_changes = [
        MigrationTableChange(
            file_path="database/migrations/2024_01_01_create_medications_table.php",
            line_number=20,
            table_name="medications",
            operation="add_column",
            column_name="rxnorm_id",
            column_type="string",
            snippet="$table->string('rxnorm_id')->nullable();",
        ),
        MigrationTableChange(
            file_path="database/migrations/2024_01_01_create_vendors_table.php",
            line_number=30,
            table_name="vendors",
            operation="add_column",
            column_name="contact_email",
            column_type="string",
            snippet="$table->string('contact_email')->nullable();",
        ),
    ]
    assert rule.analyze(facts) == []



# ==============================================================================
# 5. inline-prop-object-array
# ==============================================================================
def test_inline_prop_object_array_positive():
    rule = InlinePropObjectArrayRule(RuleConfig())
    code = """
export function View() {
    return <DataGrid payload={{ rows: [1, 2, 3], total: 3 }} />;
}
"""
    findings = rule.analyze_regex("resources/js/pages/Users/Index.tsx", code, _facts())
    assert len(findings) >= 1
    assert findings[0].rule_id == "inline-prop-object-array"


def test_inline_prop_object_array_negative_ledger():
    rule = InlinePropObjectArrayRule(RuleConfig())
    # Ledger #38, #39: Chart SVG props & test files
    code_chart = """
export function Chart() {
    return (
        <ResponsiveContainer>
            <XAxis tick={{ fontSize: 11, fill: '#888' }} stroke="#ccc" />
            <Tooltip cursor={{ strokeDasharray: '3 3' }} />
        </ResponsiveContainer>
    );
}
"""
    assert rule.analyze_regex("resources/js/components/StatsChart.tsx", code_chart, _facts()) == []

    # Test file exemption
    code_test = """
test('renders pagination', () => {
    render(<Pagination links={[{ url: '/1', label: '1' }]} />);
});
"""
    assert rule.analyze_regex("resources/js/components/Pagination.test.tsx", code_test, _facts()) == []


# ==============================================================================
# 6. missing-usememo-for-expensive-calc
# ==============================================================================
def test_missing_usememo_positive():
    rule = MissingUseMemoForExpensiveCalcRule(RuleConfig())
    code = """
export function UserList({ users }) {
    const filteredUsers = users.filter(u => u.active).map(u => ({ ...u, display: u.name }));
    return <div>{filteredUsers.length}</div>;
}
"""
    findings = rule.analyze_regex("resources/js/pages/UserList.tsx", code, _facts())
    assert len(findings) == 1
    assert findings[0].rule_id == "missing-usememo-for-expensive-calc"



def test_missing_usememo_negative_ledger():
    rule = MissingUseMemoForExpensiveCalcRule(RuleConfig())

    # Ledger #52: Object.values(...).reduce(...) metrics sum
    code_dict = """
export function Summary({ counts }) {
    const total = Object.values(counts).reduce((acc, curr) => acc + curr, 0);
    return <div>Total: {total}</div>;
}
"""
    assert rule.analyze_regex("resources/js/pages/Summary.tsx", code_dict, _facts()) == []

    # Ledger #55: JSX list return in leaf helper
    code_jsx = """
export function StatusPills({ tags }) {
    return tags.map(tag => <span key={tag}>{tag}</span>);
}
"""
    assert rule.analyze_regex("resources/js/components/StatusPills.tsx", code_jsx, _facts()) == []


# ==============================================================================
# 7. inertia-reload-without-only
# ==============================================================================
def test_inertia_reload_without_only_positive():
    rule = InertiaReloadWithoutOnlyRule(RuleConfig())
    code = """
export function Poller() {
    useEffect(() => {
        router.reload();
    }, []);
    return null;
}
"""
    findings = rule.analyze_regex("resources/js/components/Poller.tsx", code, _facts())
    assert len(findings) == 1
    assert findings[0].rule_id == "inertia-reload-without-only"


def test_inertia_reload_without_only_negative_ledger():
    rule = InertiaReloadWithoutOnlyRule(RuleConfig())
    # Ledger #64: Manual refresh click
    code_click = """
export function Toolbar() {
    return (
        <Button variant="outline" onClick={() => router.reload()}>
            Refresh
        </Button>
    );
}
"""
    assert rule.analyze_regex("resources/js/pages/Portal/Toolbar.tsx", code_click, _facts()) == []

    # Ledger #65: Post-mutation success callback
    code_mutation = """
function handleRefund() {
    post(route('refund'), {
        onSuccess: () => {
            setShowModal(false);
            router.reload({ preserveUrl: true });
        },
    });
}
"""
    assert rule.analyze_regex("resources/js/pages/Payments/Show.tsx", code_mutation, _facts()) == []


# ==============================================================================
# 8. react-no-array-index-key
# ==============================================================================
def test_react_no_array_index_key_positive():
    rule = NoArrayIndexKeyRule(RuleConfig())
    code = """
export function TodoList({ items }) {
    return (
        <ul>
            {items.map((item, index) => (
                <li key={index}>{item.title}</li>
            ))}
        </ul>
    );
}
"""
    findings = rule.analyze_regex("resources/js/components/TodoList.tsx", code, _facts())
    assert len(findings) == 1
    assert findings[0].rule_id == "react-no-array-index-key"


def test_react_no_array_index_key_negative_ledger():
    rule = NoArrayIndexKeyRule(RuleConfig())
    # Ledger #69: Read-only inline badge / code chip
    code_chip = """
export function IdentifierBlock({ externalIds }) {
    return (
        <div>
            {externalIds.map((eid, i) => (
                <code key={i} className="badge">{eid.value}</code>
            ))}
        </div>
    );
}
"""
    assert rule.analyze_regex("resources/js/components/IdentifierBlock.tsx", code_chip, _facts()) == []

    # Ledger #71: Slice preview of items
    code_preview = """
export function Preview({ items }) {
    return (
        <div>
            {items.slice(0, 50).map((item, idx) => (
                <div key={idx}>{item.name}</div>
            ))}
        </div>
    );
}
"""
    assert rule.analyze_regex("resources/js/components/Preview.tsx", code_preview, _facts()) == []

    # Ledger #72: Prefixed template key in form card
    code_card = """
export function ItemForm({ items }) {
    return (
        <div>
            {items.map((item, index) => (
                <div key={`item-${index}`} className="card">
                    <input name={`items.${index}.name`} />
                </div>
            ))}
        </div>
    );
}
"""
    assert rule.analyze_regex("resources/js/pages/Prescriptions/Create.tsx", code_card, _facts()) == []


# ==============================================================================
# 9. canonical-missing-or-invalid
# ==============================================================================
def test_canonical_missing_positive():
    rule = CanonicalMissingOrInvalidRule(RuleConfig())
    code = """
export default function Home() {
    return (
        <Head>
            <title>Home</title>
        </Head>
    );
}
"""
    findings = rule.analyze_regex("resources/js/Pages/Marketing/Home.tsx", code, _facts())
    assert len(findings) == 1
    assert findings[0].rule_id == "canonical-missing-or-invalid"


def test_canonical_missing_negative_ledger():
    rule = CanonicalMissingOrInvalidRule(RuleConfig())
    # Ledger #73: Invitation accept token
    code_invite = """
export default function Accept({ invitation }) {
    return <GuestLayout><SafeInertiaHead title="Accept" /></GuestLayout>;
}
"""
    assert rule.analyze_regex("resources/js/pages/Auth/Invitation/Accept.tsx", code_invite, _facts()) == []

    # Ledger #74: FHIR OAuth authorize
    code_oauth = """
export default function Authorize() {
    return <Head title="Authorize SMART app" />;
}
"""
    assert rule.analyze_regex("resources/js/pages/Fhir/Authorize.tsx", code_oauth, _facts()) == []

    # Ledger #75: Portal Onboarding
    code_onboard = """
export default function OnboardingIndex() {
    return <SafeInertiaHead title="Setup" />;
}
"""
    assert rule.analyze_regex("resources/js/pages/Portal/Onboarding/Index.tsx", code_onboard, _facts()) == []


# ==============================================================================
# 10. robots-directive-risk
# ==============================================================================
def test_robots_directive_risk_positive():
    rule = RobotsDirectiveRiskRule(RuleConfig())
    code = """
export default function Home() {
    return (
        <Head>
            <meta name="robots" content="noindex,nofollow" />
        </Head>
    );
}
"""
    findings = rule.analyze_regex("resources/js/Pages/Marketing/Home.tsx", code, _facts())
    assert len(findings) == 1
    assert findings[0].rule_id == "robots-directive-risk"


def test_robots_directive_risk_negative_ledger():
    rule = RobotsDirectiveRiskRule(RuleConfig())
    # Ledger #76: Appointment confirmation with privacy noarchive
    code_confirm = """
export default function Confirmation() {
    return (
        <SafeInertiaHead title="Appointment Confirmation">
            <meta name="robots" content="noindex,nofollow,noarchive" />
        </SafeInertiaHead>
    );
}
"""
    assert rule.analyze_regex("resources/js/pages/Public/AppointmentConfirmation/Show.tsx", code_confirm, _facts()) == []

    # Ledger #78: Queue TV display screen
    code_queue = """
export default function QueueDisplay() {
    return (
        <Head title="Queue Screen">
            <meta name="robots" content="noindex,nofollow" />
        </Head>
    );
}
"""
    assert rule.analyze_regex("resources/js/pages/QueueDisplay/Show.tsx", code_queue, _facts()) == []
