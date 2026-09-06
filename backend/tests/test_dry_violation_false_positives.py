from core.ruleset import RuleConfig
from rules.php.dry_violation import DryViolationRule
from schemas.facts import ClassInfo, DuplicateBlock, Facts


def test_dry_violation_collapses_repeated_hash_blocks():
    facts = Facts(project_path=".")
    facts.duplicates.extend(
        [
            DuplicateBlock(
                hash="dup-hash",
                token_count=120,
                occurrences=[("app/Foo.php", 10, 20), ("app/Bar.php", 30, 40)],
                code_snippet="if ($x) { return 1; }",
            ),
            DuplicateBlock(
                hash="dup-hash",
                token_count=130,
                occurrences=[("app/Foo.php", 18, 28), ("app/Baz.php", 50, 62)],
                code_snippet="if ($x) { return 1; }",
            ),
        ],
    )

    rule = DryViolationRule(RuleConfig())
    res = rule.run(facts, project_type="laravel_api")

    assert len(res.findings) == 1
    assert "duplicated in 3 places" in res.findings[0].description
    assert {res.findings[0].file, *set(res.findings[0].related_files)} == {
        "app/Foo.php",
        "app/Bar.php",
        "app/Baz.php",
    }


def test_dry_violation_ignores_route_registrar_boilerplate_by_default():
    facts = Facts(project_path=".")
    facts.duplicates.append(
        DuplicateBlock(
            hash="route-hash",
            token_count=180,
            occurrences=[
                ("app/Http/RouteRegistrars/Admin/A.php", 10, 35),
                ("app/Http/RouteRegistrars/Admin/B.php", 12, 37),
            ],
            code_snippet="Route::middleware(['auth'])->prefix('admin')->group(function () {});",
        ),
    )

    rule = DryViolationRule(RuleConfig())
    res = rule.run(facts, project_type="laravel_api")

    assert not res.findings


def test_dry_violation_ignores_provider_binding_boilerplate_by_default():
    facts = Facts(project_path=".")
    facts.duplicates.append(
        DuplicateBlock(
            hash="provider-hash",
            token_count=180,
            occurrences=[("app/Providers/A.php", 10, 30), ("app/Providers/B.php", 12, 32)],
            code_snippet="$this->app->bind(Foo::class, FooImpl::class);",
        ),
    )

    rule = DryViolationRule(RuleConfig())
    res = rule.run(facts, project_type="laravel_api")
    assert not res.findings


def test_dry_violation_ignores_relocated_route_registrar_boilerplate():
    facts = Facts(project_path=".")
    facts.duplicates.append(
        DuplicateBlock(
            hash="relocated-route-hash",
            token_count=180,
            occurrences=[
                ("modules/Admin/RouteRegistrars/A.php", 10, 35),
                ("packages/Backoffice/RouteRegistrars/B.php", 12, 37),
            ],
            code_snippet="Route::middleware(['auth'])->prefix('admin')->group(function () {});",
        ),
    )

    assert DryViolationRule(RuleConfig()).analyze(facts) == []


def test_dry_violation_filters_short_span_blocks_unless_token_count_is_large():
    facts = Facts(project_path=".")
    facts.duplicates.append(
        DuplicateBlock(
            hash="short-hash",
            token_count=75,
            occurrences=[("app/Services/A.php", 10, 12), ("app/Services/B.php", 20, 22)],
            code_snippet="$value = trim($value);",
        ),
    )

    rule = DryViolationRule(RuleConfig())
    res = rule.run(facts, project_type="laravel_api")
    assert not res.findings

    rule2 = DryViolationRule(RuleConfig(thresholds={"min_tokens_for_short_span": 70}))
    res2 = rule2.run(facts, project_type="laravel_api")
    assert len(res2.findings) == 1


def test_dry_violation_ignores_same_file_only_duplicates_by_default():
    facts = Facts(project_path=".")
    facts.duplicates.append(
        DuplicateBlock(
            hash="same-file",
            token_count=180,
            occurrences=[("app/Services/A.php", 10, 30), ("app/Services/A.php", 40, 60)],
            code_snippet="if ($a && $b) { $sum += 1; }",
        ),
    )

    rule = DryViolationRule(RuleConfig())
    res = rule.run(facts, project_type="laravel_api")
    assert not res.findings

    rule2 = DryViolationRule(RuleConfig(thresholds={"min_unique_files": 1}))
    res2 = rule2.run(facts, project_type="laravel_api")
    assert len(res2.findings) == 1


def test_dry_violation_ignores_low_signal_data_mapping_duplicates():
    facts = Facts(project_path=".")
    facts.duplicates.append(
        DuplicateBlock(
            hash="serializer-hash",
            token_count=96,
            occurrences=[
                ("app/Http/Controllers/Admin/TopicController.php", 30, 52),
                ("app/Services/TopicViewService.php", 40, 62),
            ],
            code_snippet=(
                "return [\n"
                "  'public_id' => $topic->public_id,\n"
                "  'title' => $topic->title,\n"
                "  'description' => $topic->description,\n"
                "  'status' => $topic->status->value,\n"
                "  'published_at' => optional($topic->published_at)?->toIso8601String(),\n"
                "  'closed_at' => optional($topic->closed_at)?->toIso8601String(),\n"
                "];"
            ),
        ),
    )

    rule = DryViolationRule(RuleConfig())
    res = rule.run(facts, project_type="laravel_api")
    assert not res.findings


def test_dry_violation_ignores_flat_mapping_in_custom_modules():
    facts = Facts(project_path=".")
    facts.duplicates.append(
        DuplicateBlock(
            hash="custom-serializer",
            token_count=96,
            occurrences=[
                ("modules/Catalog/Http/TopicPresenter.php", 30, 52),
                ("packages/PublicApi/TopicPayload.php", 40, 62),
            ],
            code_snippet=(
                "return [\n"
                "  'public_id' => $topic->public_id,\n"
                "  'title' => $topic->title,\n"
                "  'description' => $topic->description,\n"
                "  'status' => $topic->status->value,\n"
                "  'published_at' => $topic->published_at,\n"
                "  'closed_at' => $topic->closed_at,\n"
                "];"
            ),
        ),
    )

    assert DryViolationRule(RuleConfig()).analyze(facts) == []


def test_dry_violation_ignores_action_extraction_duplicates_within_same_domain():
    facts = Facts(project_path=".")
    facts.duplicates.append(
        DuplicateBlock(
            hash="action-extraction",
            token_count=136,
            occurrences=[
                ("app/Actions/Lms/AdvanceTurnAction.php", 40, 68),
                ("app/Services/Lms/LmsGameService.php", 860, 888),
            ],
            code_snippet=(
                "$nextPlayer = $this->turnService->nextPlayer($sessionId);\n"
                "$this->activityLog->record($sessionId, 'advance_turn', $actorId);\n"
                "return ['current_player_id' => $nextPlayer->id, 'session_id' => $sessionId];"
            ),
        ),
    )

    rule = DryViolationRule(RuleConfig())
    res = rule.run(facts, project_type="laravel_api")
    assert not res.findings


def test_dry_violation_recognizes_relocated_action_service_pair_from_class_facts():
    action_file = "modules/Lms/Workflows/AdvanceTurn.php"
    service_file = "packages/Lms/Application/GameCoordinator.php"
    facts = Facts(
        project_path=".",
        classes=[
            ClassInfo(
                name="AdvanceTurnAction",
                fqcn="Modules\\Lms\\Workflows\\AdvanceTurnAction",
                namespace="Modules\\Lms\\Workflows",
                file_path=action_file,
                file_hash="action",
            ),
            ClassInfo(
                name="GameCoordinatorService",
                fqcn="Packages\\Lms\\Application\\GameCoordinatorService",
                namespace="Packages\\Lms\\Application",
                file_path=service_file,
                file_hash="service",
            ),
        ],
        duplicates=[
            DuplicateBlock(
                hash="relocated-action-extraction",
                token_count=136,
                occurrences=[(action_file, 40, 68), (service_file, 80, 108)],
                code_snippet=(
                    "$next = $this->turns->advance($sessionId);\n"
                    "$this->activity->record($sessionId, 'advance', $actorId);\n"
                    "return ['current_player_id' => $next->id, 'session_id' => $sessionId];"
                ),
            ),
        ],
    )

    assert DryViolationRule(RuleConfig()).analyze(facts) == []
