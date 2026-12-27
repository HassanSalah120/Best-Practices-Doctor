from __future__ import annotations

import pytest

from core.ruleset import RuleConfig
from rules.laravel.sanctum_token_scope_missing import SanctumTokenScopeMissingRule
from schemas.facts import Facts, RouteInfo


@pytest.fixture
def sanctum_facts() -> Facts:
    route = RouteInfo(
        method="POST",
        uri="/api/login",
        file_path="routes/api.php",
        line_number=10,
        middleware=["api", "auth:sanctum"],
    )
    return Facts(project_path=".", routes=[route])


def test_sanctum_token_scope_missing_flags_unscoped_token(sanctum_facts: Facts):
    rule = SanctumTokenScopeMissingRule(RuleConfig())
    content = """<?php
namespace App\Http\Controllers;

class AuthController {
    public function login($user) {
        $token = $user->createToken('auth-token');
        return response()->json(['token' => $token->plainTextToken]);
    }
}
"""
    findings = rule.analyze_regex("app/Http/Controllers/AuthController.php", content, sanctum_facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "sanctum-token-scope-missing"
    assert "without explicit abilities" in findings[0].description


def test_sanctum_token_scope_missing_flags_empty_abilities(sanctum_facts: Facts):
    rule = SanctumTokenScopeMissingRule(RuleConfig())
    content = """<?php
namespace App\Http\Controllers;

class AuthController {
    public function login($user) {
        $token = $user->createToken('auth-token', []);
        return response()->json(['token' => $token->plainTextToken]);
    }
}
"""
    findings = rule.analyze_regex("app/Http/Controllers/AuthController.php", content, sanctum_facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "sanctum-token-scope-missing"


def test_sanctum_token_scope_missing_skips_scoped_token(sanctum_facts: Facts):
    rule = SanctumTokenScopeMissingRule(RuleConfig())
    content = """<?php
namespace App\Http\Controllers;

class AuthController {
    public function login($user) {
        $token = $user->createToken('auth-token', ['read:profile', 'invoices:view']);
        return response()->json(['token' => $token->plainTextToken]);
    }
}
"""
    findings = rule.analyze_regex("app/Http/Controllers/AuthController.php", content, sanctum_facts)
    assert findings == []


@pytest.mark.parametrize(
    "code_snippet",
    [
        "$setupToken = Password::broker()->createToken($user);",
        "$setupToken = \Illuminate\Support\Facades\Password::broker()->createToken($user);",
        "$setupToken = Password::broker('staff')->createToken($user);",
        "$setupToken = Password::createToken($user);",
        "$setupToken = $this->broker()->createToken($user);",
        "$setupToken = $broker->createToken($user);",
        "$setupToken = $passwordBroker->createToken($user);",
        "$setupToken = app('auth.password.broker')->createToken($user);",
        "Password::broker()\n            ->createToken($user);",
    ],
)
def test_sanctum_token_scope_missing_skips_password_broker_create_token(
    sanctum_facts: Facts,
    code_snippet: str,
):
    rule = SanctumTokenScopeMissingRule(RuleConfig())
    content = f"""<?php
namespace App\Services;

use Illuminate\Support\Facades\Password;

class StaffService {{
    public function createStaff($user) {{
        {code_snippet}
        return $setupToken;
    }}
}}
"""
    findings = rule.analyze_regex("app/Services/StaffService.php", content, sanctum_facts)
    assert findings == [], f"Expected no findings for password broker pattern: {code_snippet}"
