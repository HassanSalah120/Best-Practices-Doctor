"""
Regression Test Suite for Disposition Ledger Sections 1 & 2

Calibrations and reconciliations covering Findings 8–116:
1. HttpCallMissingFallbackRule (Finding 21: chained ->throw(), ->throwIf(), ->successful())
2. MissingApiResourceRule (Finding 22: StreamedResponse, BinaryFileResponse, request attribute lookups)
3. MissingForeignKeyInMigrationRule (Findings 106–108: starter sessions.user_id, users.current_team_id, alter migrations with ->change())
4. ReactProjectStructureConsistencyRule (Finding 116: resources/js/utilities/apiClient.ts)
"""

from pathlib import Path
import pytest

from core.ruleset import RuleConfig
from rules.laravel.http_call_missing_fallback import HttpCallMissingFallbackRule
from rules.laravel.missing_api_resource import MissingApiResourceRule
from rules.laravel.missing_foreign_key_in_migration import MissingForeignKeyInMigrationRule
from rules.react.project_structure_consistency import ReactProjectStructureConsistencyRule
from schemas.facts import Facts, MigrationTableChange, MigrationForeignKeyDefinition


def _php(code: str) -> str:
    cleaned = code.strip()
    if not cleaned.startswith("<?php"):
        return f"<?php\n{cleaned}"
    return cleaned


# ==============================================================================
# 1. HttpCallMissingFallbackRule Tests (Finding 21 Calibration)
# ==============================================================================

def test_http_call_missing_fallback_true_positive():
    rule = HttpCallMissingFallbackRule()
    content = _php(
        """
class PaymentGateway {
    public function charge(array $payload): void {
        Http::post('https://pay.example/charge', $payload);
    }
}
"""
    )
    findings = rule.analyze_ast("app/Services/PaymentGateway.php", content, Facts(project_path="."))
    assert len(findings) == 1
    assert findings[0].rule_id == "http-call-missing-fallback"


def test_http_call_missing_fallback_chained_throw_suppression():
    """RxNormCatalogImportService::get uses fluent ->timeout(120)->retry(3, 750)->get(...)->throw()."""
    rule = HttpCallMissingFallbackRule()
    content = _php(
        """
namespace App\\Services;

use Illuminate\\Http\\Client\\Response;
use Illuminate\\Support\\Facades\\Http;

class RxNormCatalogImportService {
    private const API_BASE = 'https://rxnav.nlm.nih.gov/REST';

    private function get(string $path, array $query = []): Response {
        return Http::acceptJson()
            ->timeout(120)
            ->retry(3, 750)
            ->get(self::API_BASE.$path, $query)
            ->throw();
    }
}
"""
    )
    findings = rule.analyze_ast("app/Services/RxNormCatalogImportService.php", content, Facts(project_path="."))
    assert findings == [], "Chained ->throw() on Laravel Http client guarantees response check and must not be flagged"


def test_http_call_missing_fallback_assigned_with_throw_suppression():
    rule = HttpCallMissingFallbackRule()
    content = _php(
        """
namespace App\\Services;

use Illuminate\\Support\\Facades\\Http;

class LabOrderSyncService {
    public function sync(string $url): void {
        $response = Http::get($url);
        $response->throw();
    }
}
"""
    )
    findings = rule.analyze_ast("app/Services/LabOrderSyncService.php", content, Facts(project_path="."))
    assert findings == [], "$response->throw() must be recognized as a valid response guard"


def test_http_call_missing_fallback_throw_if_suppression():
    rule = HttpCallMissingFallbackRule()
    content = _php(
        """
namespace App\\Services;

use Illuminate\\Support\\Facades\\Http;

class LabOrderSyncService {
    public function sync(string $url): void {
        $response = Http::get($url);
        $response->throwIf(fn ($res) => $res->status() >= 500);
    }
}
"""
    )
    findings = rule.analyze_ast("app/Services/LabOrderSyncService.php", content, Facts(project_path="."))
    assert findings == [], "$response->throwIf(...) must be recognized as a valid response guard"


# ==============================================================================
# 2. MissingApiResourceRule Tests (Finding 22 Calibration)
# ==============================================================================

def test_missing_api_resource_true_positive():
    rule = MissingApiResourceRule(RuleConfig())
    content = _php(
        """
namespace App\\Http\\Controllers\\Api;

use App\\Models\\User;

class UserController extends Controller {
    public function index() {
        return User::all();
    }
}
"""
    )
    findings = rule.analyze_regex("app/Http/Controllers/Api/UserController.php", content, Facts(project_path="."))
    assert len(findings) == 1
    assert findings[0].rule_id == "missing-api-resource"


def test_missing_api_resource_streamed_response_suppression():
    """FhirController::streamAttachment returns StreamedResponse and gets clinic ID from request attributes."""
    rule = MissingApiResourceRule(RuleConfig())
    content = _php(
        """
namespace App\\Http\\Controllers\\Api;

use Symfony\\Component\\HttpFoundation\\StreamedResponse;
use Illuminate\\Http\\JsonResponse;
use Illuminate\\Http\\Request;

class FhirController extends Controller {
    public function streamAttachment(Request $request, string $id, int $index): StreamedResponse|JsonResponse {
        if ($index !== 0) {
            return response()->json(['error' => 'Not found'], 404);
        }
        $response = $this->documents->stream($id, (string) $request->attributes->get('fhir.clinic_id'));
        return $response;
    }
}
"""
    )
    findings = rule.analyze_regex("app/Http/Controllers/Api/FhirController.php", content, Facts(project_path="."))
    assert findings == [], "Methods returning StreamedResponse and using request attribute getters must not be flagged"


def test_missing_api_resource_stream_response_helper_suppression():
    rule = MissingApiResourceRule(RuleConfig())
    content = _php(
        """
namespace App\\Http\\Controllers\\Api;

use Illuminate\\Http\\Request;

class ExportController extends Controller {
    public function export(Request $request) {
        return response()->stream(function () {
            echo "csv data";
        });
    }
}
"""
    )
    findings = rule.analyze_regex("app/Http/Controllers/Api/ExportController.php", content, Facts(project_path="."))
    assert findings == [], "response()->stream(...) calls must not be flagged as missing api resource"


# ==============================================================================
# 3. MissingForeignKeyInMigrationRule Tests (Findings 106–108 Calibration)
# ==============================================================================

def test_missing_foreign_key_in_migration_true_positive():
    rule = MissingForeignKeyInMigrationRule()
    facts = Facts(project_path=".")
    facts.migration_table_changes = [
        MigrationTableChange(
            file_path="database/migrations/2026_01_01_000001_create_orders_table.php",
            line_number=15,
            table_name="orders",
            operation="add_column",
            column_name="customer_id",
            column_type="foreignId",
            snippet="$table->foreignId('customer_id');",
        )
    ]
    findings = rule.analyze(facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "missing-foreign-key-in-migration"


def test_missing_foreign_key_in_migration_sessions_user_id_suppression():
    """Default Laravel sessions table user_id is intentionally unconstrained."""
    rule = MissingForeignKeyInMigrationRule()
    facts = Facts(project_path=".")
    facts.migration_table_changes = [
        MigrationTableChange(
            file_path="database/migrations/0001_01_01_000000_create_users_table.php",
            line_number=34,
            table_name="sessions",
            operation="add_column",
            column_name="user_id",
            column_type="uuid",
            snippet="$table->foreignId('user_id')->nullable()->index();",
        )
    ]
    findings = rule.analyze(facts)
    assert findings == [], "Default Laravel starter sessions table user_id must not be flagged"


def test_missing_foreign_key_in_migration_users_current_team_id_suppression():
    """Default Laravel Jetstream/Fortify users table current_team_id is created before teams table."""
    rule = MissingForeignKeyInMigrationRule()
    facts = Facts(project_path=".")
    facts.migration_table_changes = [
        MigrationTableChange(
            file_path="database/migrations/0001_01_01_000000_create_users_table.php",
            line_number=21,
            table_name="users",
            operation="add_column",
            column_name="current_team_id",
            column_type="foreignId",
            snippet="$table->foreignId('current_team_id')->nullable();",
        )
    ]
    findings = rule.analyze(facts)
    assert findings == [], "Default Laravel starter users current_team_id must not be flagged"


def test_missing_foreign_key_in_migration_alter_column_change_suppression():
    """Alter migrations modifying existing column nullability with ->change() must not be flagged."""
    rule = MissingForeignKeyInMigrationRule()
    facts = Facts(project_path=".")
    facts.migration_table_changes = [
        MigrationTableChange(
            file_path="database/migrations/2026_03_02_000010_make_insurance_carrier_id_nullable.php",
            line_number=14,
            table_name="insurance_policies",
            operation="add_column",
            column_name="insurance_carrier_id",
            column_type="foreignUuid",
            snippet="$table->foreignUuid('insurance_carrier_id')->nullable()->change();",
        )
    ]
    findings = rule.analyze(facts)
    assert findings == [], "Alter migration statements containing ->change() must be excluded"


# ==============================================================================
# 4. ReactProjectStructureConsistencyRule Tests (Finding 116 Verification)
# ==============================================================================

def test_react_project_structure_utilities_apiclient_allowed():
    """resources/js/utilities/apiClient.ts is an approved shared utilities path under RULE[user_global]."""
    rule = ReactProjectStructureConsistencyRule(RuleConfig())
    facts = Facts(
        project_path=".",
        files=[
            "resources/js/utilities/apiClient.ts",
            "resources/js/components/Button.tsx",
            "resources/js/pages/Dashboard.tsx",
        ],
    )
    findings = rule.analyze(facts)
    assert not any(
        f.file == "resources/js/utilities/apiClient.ts" for f in findings
    ), "resources/js/utilities/apiClient.ts is an approved shared utilities pattern and must not be flagged"
