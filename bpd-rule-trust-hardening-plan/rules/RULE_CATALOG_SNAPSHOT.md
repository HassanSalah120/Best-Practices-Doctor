# Rules Catalog

**Snapshot:** 2026-09-13
**Runtime source:** backend/core/rule_registry.py → REGISTERED_RULES
**Purpose:** inventory and false-positive review queue. This is an audit snapshot, not a claim that any rule is correct or incorrect.

## What this catalog tells us

- Runtime registry: **339 rules** (332 manually registered, 339 discovered/registered at runtime).
- “Test reference” means the rule ID appears somewhere under backend/tests; it is not proof of behavioral coverage.
- “Review-first” is a static triage heuristic based on naming signals and/or no test reference. It is not a false-positive verdict.
- A rule can be marked bad only after a representative positive, near-miss, and false-positive/unknown case is reviewed.

## Inventory summary

| Dimension | Counts |
|---|---|
| Category | accessibility: 41; architecture: 35; compatibility: 4; complexity: 2; data_integrity: 17; dry: 2; laravel_best_practice: 6; maintainability: 20; observability: 8; operations: 8; performance: 25; react_best_practice: 70; reliability: 14; security: 78; seo: 7; validation: 2 |
| Default severity | critical: 9; high: 130; low: 55; medium: 145 |
| Evidence hook | AST: 37; AST+regex: 3; facts: 109; regex: 190 |
| Review tier | baseline: 168; review: 112; review-first: 59 |
| Test reference | no: 52; yes: 287 |

## Review order

1. Review-first + critical/high severity.
2. Review-first rules with regex-only evidence.
3. Rules with no test reference.
4. Rules named as suggestions, recommendations, missing/absence checks, consistency/style checks, or broad architecture/quality heuristics.
5. Rules with repeated user feedback or duplicate findings.

For each candidate, record actual project shape, evidence available, expected result, observed result, and a regression fixture before changing severity, thresholds, or applicability.

## Full runtime inventory

| Rule ID | Source module | Category | Default | Evidence hook | Test ref | Static flags | Review tier |
|---|---|---|---|---|---|---|---|
| accessible-authentication | backend/rules/react/accessible_authentication.py | accessibility | medium | regex | yes | — | baseline |
| action-class-naming-consistency | backend/rules/laravel/action_class_naming_consistency.py | architecture | low | facts | yes | consistency/naming | review-first |
| action-class-suggestion | backend/rules/laravel/action_class_suggestion.py | architecture | low | facts | yes | suggestion | review |
| animation-no-pause-control | backend/rules/react/animation_no_pause_control.py | accessibility | medium | regex | no | no_ | review-first |
| anonymous-default-export-component | backend/rules/react/anonymous_default_export_component.py | react_best_practice | medium | regex | yes | — | baseline |
| apg-accordion-disclosure-contract | backend/rules/react/wcag_apg_ast_rules.py | accessibility | medium | AST | yes | — | baseline |
| apg-combobox-contract | backend/rules/react/wcag_apg_ast_rules.py | accessibility | high | AST | yes | — | baseline |
| apg-menu-button-contract | backend/rules/react/wcag_apg_ast_rules.py | accessibility | high | AST | yes | — | baseline |
| apg-tabs-keyboard-contract | backend/rules/react/wcag_apg_ast_rules.py | accessibility | high | AST | yes | — | baseline |
| api-debug-trace-leak | backend/rules/laravel/api_debug_trace_leak.py | observability | high | regex | no | — | review-first |
| api-endpoint-missing-idempotency-key | backend/rules/laravel/api_endpoint_missing_idempotency_key.py | reliability | high | regex | yes | missing | review |
| api-key-in-client-bundle | backend/rules/react/api_key_in_client_bundle.py | security | critical | regex | yes | — | baseline |
| api-resource-usage | backend/rules/laravel/api_resource_usage.py | laravel_best_practice | medium | regex | yes | — | baseline |
| api-response-inconsistent-shape | backend/rules/laravel/api_response_inconsistent_shape.py | laravel_best_practice | medium | AST | yes | — | baseline |
| app-debug-not-false-in-production | backend/rules/devops/app_debug_not_false_in_production.py | operations | high | facts | yes | — | baseline |
| app-env-not-set-to-production | backend/rules/devops/app_env_not_set_to_production.py | operations | medium | facts | yes | — | baseline |
| archive-upload-zip-slip-risk | backend/rules/laravel/archive_upload_zip_slip_risk.py | security | high | regex | yes | — | baseline |
| array-unpacking-in-loop | backend/rules/php/array_unpacking_in_loop.py | performance | high | regex | no | — | review-first |
| asset-versioning-check | backend/rules/laravel/asset_versioning_check.py | reliability | low | facts | yes | — | baseline |
| authorization-bypass-risk | backend/rules/laravel/authorization_bypass_risk.py | security | high | facts | yes | — | baseline |
| authorization-missing-on-sensitive-reads | backend/rules/laravel/authorization_missing_on_sensitive_reads.py | security | medium | facts | yes | missing | review |
| autocomplete-missing | backend/rules/react/autocomplete_missing.py | accessibility | low | regex | yes | missing | review |
| autoplay-media | backend/rules/react/autoplay_media.py | accessibility | high | regex | yes | — | baseline |
| avoid-props-to-state-copy | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | medium | AST | yes | — | baseline |
| blade-component-no-fallback-slot | backend/rules/laravel/blade_component_no_fallback_slot.py | maintainability | low | regex | yes | no_ | review |
| blade-queries | backend/rules/laravel/blade_queries.py | performance | high | facts | yes | — | baseline |
| blade-xss-risk | backend/rules/laravel/blade_xss_risk.py | security | medium | facts | yes | — | baseline |
| broadcast-channel-authorization-missing | backend/rules/laravel/broadcast_channel_authorization_missing.py | security | high | facts | yes | missing | review |
| bulk-insert-missing | backend/rules/php/bulk_insert_missing.py | performance | medium | regex | no | missing | review-first |
| business-logic-in-migration | backend/rules/laravel/business_logic_in_migration.py | data_integrity | high | regex | no | — | review-first |
| button-text-vague | backend/rules/react/button_text_vague.py | accessibility | low | regex | yes | vague | review |
| cache-missing-fallback | backend/rules/laravel/cache_missing_fallback.py | reliability | high | AST | yes | missing | review |
| cache-stampede-risk | backend/rules/laravel/cache_stampede_risk.py | reliability | high | regex | no | — | review-first |
| canonical-missing-or-invalid | backend/rules/react/react_seo_expansion_rules.py | seo | medium | regex | yes | missing | review |
| catch-too-broad | backend/rules/php/catch_too_broad.py | maintainability | medium | regex | yes | — | baseline |
| chunk-missing-for-large-datasets | backend/rules/laravel/chunk_missing_for_large_datasets.py | reliability | medium | regex | no | missing | review-first |
| ci-cd-hardening-missing | backend/rules/devops/ci_cd_hardening_missing.py | operations | medium | facts | no | missing | review-first |
| circular-dependency | backend/rules/php/circular_dependency.py | architecture | high | facts | yes | — | baseline |
| client-open-redirect-unvalidated-navigation | backend/rules/react/client_open_redirect_unvalidated_navigation.py | security | high | regex | yes | — | baseline |
| client-side-auth-only | backend/rules/react/client_side_auth_only.py | security | high | regex | no | — | review-first |
| color-contrast-ratio | backend/rules/react/color_contrast_ratio.py | accessibility | high | regex | yes | — | baseline |
| column-selection-suggestion | backend/rules/laravel/column_selection_suggestion.py | performance | low | facts | yes | suggestion | review |
| command-injection-risk | backend/rules/php/command_injection_risk.py | security | high | facts | yes | — | baseline |
| composer-dependency-below-secure-version | backend/rules/laravel/composer_dependency_below_secure_version.py | compatibility | high | regex | yes | — | baseline |
| composite-index-on-tenant-models | backend/rules/laravel/composite_index_on_tenant_models.py | data_integrity | low | facts | no | — | review-first |
| config-in-loop | backend/rules/php/config_in_loop.py | performance | medium | facts | no | — | review-first |
| console-command-missing-tenant-scope | backend/rules/laravel/console_command_missing_tenant_scope.py | operations | high | regex | yes | missing | review |
| console-log-in-production-code | backend/rules/react/console_log_in_production_code.py | react_best_practice | medium | regex | yes | — | baseline |
| context-oversized-provider | backend/rules/react/react_gap_expansion_rules.py | performance | medium | AST | yes | — | baseline |
| context-provider-inline-value | backend/rules/react/context_provider_inline_value.py | performance | medium | regex | yes | inline | review |
| contract-suggestion | backend/rules/laravel/contract_suggestion.py | architecture | low | facts | yes | suggestion | review |
| controlled-uncontrolled-input-mismatch | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | high | AST | yes | — | baseline |
| controller-business-logic | backend/rules/laravel/controller_business_logic.py | architecture | high | facts | yes | — | baseline |
| controller-index-filter-duplication | backend/rules/laravel/controller_index_filter_duplication.py | architecture | medium | facts | yes | — | baseline |
| controller-inheritance-inconsistency | backend/rules/laravel/controller_inheritance_inconsistency.py | architecture | low | facts | no | consistency | review-first |
| controller-inline-validation | backend/rules/laravel/controller_validation_inline.py | validation | medium | facts | yes | inline | review |
| controller-query-direct | backend/rules/laravel/controller_query_direct.py | laravel_best_practice | high | facts | yes | — | baseline |
| controller-returning-view-in-api | backend/rules/laravel/controller_returning_view_in_api.py | architecture | medium | regex | yes | — | baseline |
| cookie-samesite-missing | backend/rules/laravel/cookie_samesite_missing.py | security | medium | regex | yes | missing | review |
| cors-misconfiguration | backend/rules/laravel/cors_misconfiguration.py | security | high | regex | yes | — | baseline |
| crawlable-internal-navigation-required | backend/rules/react/react_seo_expansion_rules.py | seo | medium | regex | yes | — | baseline |
| cross-feature-import-boundary | backend/rules/react/cross_feature_import_boundary.py | architecture | medium | regex | yes | — | baseline |
| csrf-exception-wildcard-risk | backend/rules/laravel/csrf_exception_wildcard_risk.py | security | high | regex | yes | — | baseline |
| css-color-only-state-indicator | backend/rules/react/css_tailwind_accessibility_rules.py | accessibility | medium | regex | yes | — | baseline |
| css-fixed-layout-px | backend/rules/react/css_tailwind_best_practice_rules.py | react_best_practice | low | regex | yes | — | baseline |
| css-focus-outline-without-replacement | backend/rules/react/css_tailwind_accessibility_rules.py | accessibility | high | regex | yes | — | baseline |
| css-font-size-px | backend/rules/react/css_tailwind_best_practice_rules.py | react_best_practice | medium | regex | yes | — | baseline |
| css-hover-only-interaction | backend/rules/react/css_tailwind_accessibility_rules.py | accessibility | medium | regex | yes | — | baseline |
| css-spacing-px | backend/rules/react/css_tailwind_best_practice_rules.py | react_best_practice | medium | regex | yes | — | baseline |
| custom-exception-suggestion | backend/rules/laravel/custom_exception_suggestion.py | architecture | high | facts | yes | suggestion | review |
| dangerous-html-sink-without-sanitizer | backend/rules/react/dangerous_html_sink_without_sanitizer.py | security | high | AST | yes | — | baseline |
| date-format-missing-cast | backend/rules/laravel/date_format_missing_cast.py | data_integrity | low | regex | no | missing | review-first |
| debug-exposure-risk | backend/rules/laravel/debug_exposure_risk.py | observability | high | regex | yes | — | baseline |
| debug-mode-exposure | backend/rules/laravel/debug_mode_exposure.py | observability | medium | regex | yes | — | baseline |
| derived-state-in-effect | backend/rules/react/derived_state_in_effect.py | react_best_practice | medium | regex | yes | — | baseline |
| destructive-migration-without-safety-guard | backend/rules/laravel/destructive_migration_without_safety_guard.py | data_integrity | high | facts | yes | — | baseline |
| dialog-focus-restore-missing | backend/rules/react/wcag_apg_ast_rules.py | accessibility | high | AST | yes | missing | review |
| dry-violation | backend/rules/php/dry_violation.py | dry | medium | facts | yes | — | baseline |
| dto-suggestion | backend/rules/laravel/dto_suggestion.py | maintainability | low | facts | yes | suggestion | review |
| duplicate-key-source | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | medium | AST | yes | — | baseline |
| duplicate-route-definition | backend/rules/laravel/duplicate_route_definition.py | architecture | high | facts | yes | — | baseline |
| eager-loading | backend/rules/laravel/eager_loading.py | performance | medium | facts | yes | — | baseline |
| effect-event-relay-smell | backend/rules/react/effect_event_relay_smell.py | react_best_practice | medium | regex | yes | — | baseline |
| eloquent-raw-where-string | backend/rules/laravel/eloquent_raw_where_string.py | security | high | regex | yes | — | baseline |
| enum-suggestion | backend/rules/laravel/enum_suggestion.py | dry | low | facts | yes | suggestion | review |
| env-committed-to-git | backend/rules/devops/env_committed_to_git.py | operations | critical | facts | yes | — | baseline |
| env-example-missing-or-out-of-sync | backend/rules/devops/env_example_missing_or_out_of_sync.py | operations | medium | facts | yes | missing | review |
| env-outside-config | backend/rules/laravel/env_usage.py | laravel_best_practice | medium | facts | yes | — | baseline |
| error-message-missing | backend/rules/react/error_message_missing.py | accessibility | medium | regex | yes | missing | review |
| error-pages-missing | backend/rules/laravel/error_pages_missing.py | laravel_best_practice | low | facts | yes | missing | review |
| exception-swallowing | backend/rules/php/exception_swallowing.py | maintainability | high | regex | no | — | review-first |
| exhaustive-deps-ast | backend/rules/react/exhaustive_deps_ast.py | react_best_practice | high | AST | yes | — | baseline |
| fat-controller | backend/rules/laravel/fat_controller.py | architecture | high | facts | yes | — | baseline |
| focus-indicator-missing | backend/rules/react/focus_indicator_missing.py | accessibility | high | regex | yes | missing | review |
| focus-lost-on-route-change | backend/rules/react/focus_lost_on_route_change.py | accessibility | medium | regex | no | — | review-first |
| focus-not-obscured | backend/rules/react/focus_not_obscured.py | accessibility | medium | regex | yes | — | baseline |
| forced-login-without-authorization | backend/rules/laravel/forced_login_without_authorization.py | security | critical | regex | yes | — | baseline |
| form-double-submit | backend/rules/react/form_double_submit.py | react_best_practice | high | regex | no | — | review-first |
| form-label-association | backend/rules/react/form_label_association.py | accessibility | high | AST+regex | yes | — | baseline |
| god-class | backend/rules/php/god_class.py | maintainability | high | facts | yes | god | review |
| h1-singleton-violation | backend/rules/react/react_seo_expansion_rules.py | seo | medium | regex | yes | — | baseline |
| hardcoded-magic-strings | backend/rules/laravel/hardcoded_magic_strings.py | maintainability | low | regex | yes | hardcoded | review |
| hardcoded-secrets | backend/rules/laravel/hardcoded_secrets.py | security | high | regex | yes | hardcoded | review |
| hardcoded-user-facing-strings | backend/rules/react/hardcoded_user_facing_strings.py | react_best_practice | medium | regex | yes | hardcoded | review |
| heading-order | backend/rules/react/heading_order.py | accessibility | medium | regex | yes | — | baseline |
| heavy-logic-in-routes | backend/rules/laravel/heavy_logic_in_routes.py | architecture | medium | regex | no | — | review-first |
| high-complexity | backend/rules/php/complexity.py | complexity | medium | facts | yes | complexity | review |
| high-coupling-class | backend/rules/php/high_coupling_class.py | architecture | medium | facts | yes | coupling | review |
| high-privilege-action-missing-authorization | backend/rules/laravel/high_privilege_action_missing_authorization.py | security | critical | regex | no | missing | review-first |
| hooks-in-conditional-or-loop | backend/rules/react/hooks_in_conditional_or_loop.py | react_best_practice | high | regex | yes | — | baseline |
| host-header-poisoning-risk | backend/rules/laravel/host_header_poisoning_risk.py | security | high | facts | yes | — | baseline |
| http-call-missing-fallback | backend/rules/laravel/http_call_missing_fallback.py | reliability | high | AST | yes | missing | review |
| idor-risk-missing-ownership-check | backend/rules/laravel/idor_risk_missing_ownership_check.py | security | high | facts | yes | missing | review |
| img-alt-missing | backend/rules/react/img_alt_missing.py | accessibility | high | regex | yes | missing | review |
| inertia-api-route-returns-inertia | backend/rules/laravel/inertia_api_route_returns_inertia.py | architecture | high | regex | yes | — | baseline |
| inertia-conditional-wants-json | backend/rules/laravel/inertia_conditional_wants_json.py | architecture | high | regex | yes | — | baseline |
| inertia-form-uses-fetch | backend/rules/react/inertia_form_uses_fetch.py | react_best_practice | medium | regex | yes | — | baseline |
| inertia-get-with-side-effects | backend/rules/laravel/inertia_get_with_side_effects.py | architecture | high | facts | yes | — | baseline |
| inertia-hybrid-controller | backend/rules/laravel/inertia_hybrid_controller.py | architecture | medium | regex | yes | — | baseline |
| inertia-internal-link-anchor | backend/rules/react/inertia_internal_link_anchor.py | react_best_practice | medium | regex | yes | — | baseline |
| inertia-page-missing-error-boundary | backend/rules/react/inertia_page_missing_error_boundary.py | react_best_practice | medium | regex | yes | missing | review |
| inertia-page-missing-head | backend/rules/react/inertia_page_missing_head.py | react_best_practice | medium | regex | yes | missing | review |
| inertia-post-returns-render | backend/rules/laravel/inertia_post_returns_render.py | architecture | high | facts | yes | — | baseline |
| inertia-reload-without-only | backend/rules/react/inertia_reload_without_only.py | performance | medium | regex | yes | — | baseline |
| inertia-route-returns-json-response | backend/rules/laravel/inertia_route_returns_json_response.py | architecture | medium | regex | yes | — | baseline |
| inertia-session-flash-on-api | backend/rules/laravel/inertia_session_flash_on_api.py | architecture | medium | facts | yes | — | baseline |
| inertia-shared-props-eager-query | backend/rules/laravel/inertia_shared_props_eager_query.py | performance | medium | regex | yes | — | baseline |
| inertia-shared-props-payload-budget | backend/rules/laravel/inertia_shared_props_payload_budget.py | performance | medium | regex | yes | — | baseline |
| inertia-shared-props-sensitive-data | backend/rules/laravel/inertia_shared_props_sensitive_data.py | security | high | regex | yes | — | baseline |
| inline-api-logic | backend/rules/react/inline_logic.py | react_best_practice | medium | regex | yes | inline | review |
| inline-prop-object-array | backend/rules/react/advanced_frontend_props.py | react_best_practice | medium | regex | yes | inline | review |
| input-debounce-missing | backend/rules/react/input_debounce_missing.py | performance | medium | regex | no | missing | review-first |
| insecure-deserialization | backend/rules/laravel/insecure_deserialization.py | security | high | regex | yes | — | baseline |
| insecure-file-download-response | backend/rules/laravel/insecure_file_download_response.py | security | high | regex | yes | — | baseline |
| insecure-postmessage-origin-wildcard | backend/rules/react/insecure_postmessage_origin_wildcard.py | security | high | regex | yes | — | baseline |
| insecure-random-for-security | backend/rules/laravel/insecure_random_for_security.py | security | medium | regex | yes | — | baseline |
| insecure-session-cookie-config | backend/rules/laravel/insecure_session_cookie_config.py | security | high | regex | yes | — | baseline |
| interactive-accessible-name-required | backend/rules/react/wcag_apg_ast_rules.py | accessibility | high | AST | yes | — | baseline |
| interactive-element-a11y | backend/rules/react/interactive_element_a11y.py | accessibility | high | AST+regex | yes | — | baseline |
| ioc-instead-of-new | backend/rules/laravel/ioc_instead_of_new.py | architecture | medium | facts | yes | — | baseline |
| job-http-call-missing-timeout | backend/rules/laravel/job_http_call_missing_timeout.py | reliability | medium | regex | yes | missing | review |
| job-missing-idempotency-guard | backend/rules/laravel/job_missing_idempotency_guard.py | reliability | medium | regex | yes | missing | review |
| job-missing-retry-policy | backend/rules/laravel/job_missing_retry_policy.py | reliability | medium | regex | yes | missing | review |
| jsonld-structured-data-invalid-or-mismatched | backend/rules/react/react_seo_expansion_rules.py | seo | medium | regex | yes | structure | review |
| jsx-aria-attribute-format | backend/rules/react/wcag_apg_ast_rules.py | accessibility | medium | AST | yes | — | baseline |
| language-attribute-missing | backend/rules/react/language_attribute_missing.py | accessibility | high | regex | yes | missing | review |
| laravel-naming-conventions | backend/rules/laravel/laravel_naming_conventions.py | maintainability | low | regex | yes | naming | review |
| laravel-sql-injection-risk | backend/rules/laravel/sql_injection_risk.py | security | high | regex | no | — | review-first |
| large-custom-hook | backend/rules/react/large_custom_hook.py | react_best_practice | medium | regex | yes | — | baseline |
| large-react-component | backend/rules/react/large_component.py | react_best_practice | medium | facts | yes | — | baseline |
| lazy-without-suspense | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | high | AST | yes | — | baseline |
| link-text-vague | backend/rules/react/link_text_vague.py | accessibility | low | regex | yes | vague | review |
| listener-shouldqueue-missing-for-io-bound-handler | backend/rules/laravel/listener_shouldqueue_missing_for_io_bound_handler.py | reliability | medium | facts | yes | missing/should | review-first |
| livewire-public-prop-mass-assignment | backend/rules/laravel/livewire_public_prop_mass_assignment.py | security | high | regex | yes | — | baseline |
| long-method | backend/rules/php/long_method.py | complexity | low | facts | yes | — | baseline |
| long-page-no-toc | backend/rules/react/long_page_no_toc.py | accessibility | low | regex | yes | no_ | review |
| loose-default-object-prop | backend/rules/react/advanced_frontend_props.py | react_best_practice | medium | regex | no | — | review-first |
| low-coverage-files | backend/rules/php/low_coverage_files.py | maintainability | medium | facts | yes | coverage | review |
| malformed-authorization-call | backend/rules/laravel/malformed_authorization_call.py | security | high | regex | no | — | review-first |
| mass-assignment-risk | backend/rules/laravel/mass_assignment_risk.py | data_integrity | high | facts | yes | — | baseline |
| massive-model | backend/rules/laravel/massive_model.py | maintainability | medium | facts | yes | — | baseline |
| meta-description-missing-or-generic | backend/rules/react/react_seo_expansion_rules.py | seo | low | regex | yes | missing | review |
| missing-api-rate-limit-headers | backend/rules/laravel/missing_api_rate_limit_headers.py | observability | low | facts | yes | missing | review |
| missing-api-resource | backend/rules/laravel/missing_api_resource.py | architecture | low | regex | yes | missing | review |
| missing-auth-on-mutating-api-routes | backend/rules/laravel/missing_auth_on_mutating_api_routes.py | security | high | regex | yes | missing | review |
| missing-cache-for-reference-data | backend/rules/laravel/missing_cache_for_reference_data.py | performance | low | facts | yes | missing | review |
| missing-circuit-breaker | backend/rules/laravel/missing_circuit_breaker.py | reliability | medium | regex | no | missing | review-first |
| missing-content-security-policy | backend/rules/laravel/missing_content_security_policy.py | security | high | regex | yes | missing | review |
| missing-csrf-token-verification | backend/rules/laravel/missing_csrf_token_verification.py | security | high | facts | yes | missing | review |
| missing-domain-event | backend/rules/laravel/missing_domain_event.py | architecture | low | regex | no | missing | review-first |
| missing-empty-state | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | low | AST | yes | missing | review |
| missing-error-boundary-general | backend/rules/react/missing_error_boundary_general.py | react_best_practice | high | regex | no | missing | review-first |
| missing-feature-flag-pattern | backend/rules/laravel/missing_feature_flag_pattern.py | architecture | low | facts | yes | missing | review |
| missing-fieldset-legend | backend/rules/react/missing_fieldset_legend.py | accessibility | high | regex | no | missing | review-first |
| missing-foreign-key-in-migration | backend/rules/laravel/missing_foreign_key_in_migration.py | data_integrity | medium | facts | yes | missing | review |
| missing-form-request | backend/rules/laravel/missing_form_request.py | validation | medium | facts | yes | missing | review |
| missing-health-check-endpoint | backend/rules/laravel/missing_health_check_endpoint.py | observability | medium | facts | no | missing | review-first |
| missing-hsts-header | backend/rules/laravel/missing_hsts_header.py | security | high | regex | yes | missing | review |
| missing-https-enforcement | backend/rules/laravel/missing_https_enforcement.py | security | high | facts | yes | missing | review |
| missing-index-on-lookup-columns | backend/rules/laravel/missing_index_on_lookup_columns.py | data_integrity | medium | facts | yes | missing | review |
| missing-inventory-lock-on-decrement | backend/rules/laravel/missing_inventory_lock_on_decrement.py | data_integrity | high | facts | yes | missing | review |
| missing-key-on-list-render | backend/rules/react/missing_key_on_list_render.py | react_best_practice | high | regex | yes | missing | review |
| missing-list-virtualization | backend/rules/react/missing_list_virtualization.py | performance | medium | regex | no | missing | review-first |
| missing-loading-state | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | low | AST | yes | missing | review |
| missing-model-factory | backend/rules/laravel/missing_model_factory.py | data_integrity | medium | facts | no | missing | review-first |
| missing-model-observer-registration | backend/rules/laravel/missing_model_observer_registration.py | data_integrity | high | facts | yes | missing | review |
| missing-null-guard-after-relation-load | backend/rules/laravel/missing_null_guard_after_relation_load.py | data_integrity | medium | regex | no | missing | review-first |
| missing-pagination | backend/rules/laravel/missing_pagination.py | performance | medium | facts | yes | missing | review |
| missing-props-type | backend/rules/react/missing_props_type.py | react_best_practice | low | regex | yes | missing | review |
| missing-queue-worker-supervision | backend/rules/devops/missing_queue_worker_supervision.py | operations | medium | facts | yes | missing | review |
| missing-rate-limiting | backend/rules/laravel/missing_rate_limiting.py | security | high | facts | yes | missing | review |
| missing-return-type-nullable | backend/rules/php/missing_return_type_nullable.py | maintainability | high | regex | yes | missing | review |
| missing-route-code-splitting | backend/rules/react/missing_route_code_splitting.py | performance | medium | regex | yes | missing | review |
| missing-strict-types | backend/rules/php/missing_strict_types.py | compatibility | medium | regex | no | missing | review-first |
| missing-throttle-on-auth-api-routes | backend/rules/laravel/missing_throttle_on_auth_api_routes.py | security | medium | regex | yes | missing | review |
| missing-type-declarations | backend/rules/php/missing_type_declarations.py | maintainability | medium | regex | no | missing | review-first |
| missing-usecallback-for-event-handlers | backend/rules/react/missing_usecallback_for_event_handlers.py | react_best_practice | medium | regex | yes | missing | review |
| missing-usememo-for-expensive-calc | backend/rules/react/missing_usememo_for_expensive_calc.py | react_best_practice | medium | regex | yes | missing | review |
| modal-trap-focus | backend/rules/react/modal_trap_focus.py | accessibility | high | AST+regex | yes | — | baseline |
| model-cross-model-query | backend/rules/laravel/model_cross_model_query.py | architecture | low | facts | yes | — | baseline |
| model-hidden-sensitive-attributes-missing | backend/rules/laravel/model_hidden_sensitive_attributes_missing.py | data_integrity | high | facts | yes | missing | review |
| multiple-exported-react-components | backend/rules/react/multiple_exported_components_per_file.py | react_best_practice | low | regex | yes | — | baseline |
| mutable-global-state | backend/rules/php/mutable_global_state.py | maintainability | high | regex | no | — | review-first |
| n-plus-one-risk | backend/rules/laravel/n_plus_one_risk.py | performance | high | facts | yes | — | baseline |
| negative-stock-not-guarded | backend/rules/laravel/negative_stock_not_guarded.py | data_integrity | high | facts | yes | — | baseline |
| no-closure-routes | backend/rules/laravel/no_closure_routes.py | architecture | medium | regex | yes | no_ | review |
| no-dangerously-set-inner-html | backend/rules/react/no_dangerously_set_inner_html.py | security | critical | regex | yes | no_ | review |
| no-direct-useeffect | backend/rules/react/no_direct_useeffect.py | react_best_practice | low | AST | yes | no_ | review |
| no-inline-hooks | backend/rules/react/no_inline_hooks.py | react_best_practice | medium | regex | yes | inline/no_ | review-first |
| no-inline-services | backend/rules/react/no_inline_services.py | react_best_practice | medium | regex | yes | inline/no_ | review-first |
| no-inline-types | backend/rules/react/no_inline_types.py | react_best_practice | medium | regex | yes | inline/no_ | review-first |
| no-json-encode-in-controllers | backend/rules/laravel/no_json_encode_in_controllers.py | laravel_best_practice | medium | regex | yes | no_ | review |
| no-log-debug-in-app | backend/rules/laravel/no_log_debug_in_app.py | observability | low | regex | yes | no_ | review |
| no-logging-strategy-configured | backend/rules/devops/no_logging_strategy_configured.py | observability | low | facts | yes | no_ | review |
| no-nested-components | backend/rules/react/no_nested_components.py | performance | high | regex | yes | no_ | review |
| no-pagination-on-relationship | backend/rules/laravel/no_pagination_on_relationship.py | performance | medium | AST | yes | no_ | review |
| notification-shouldqueue-missing | backend/rules/laravel/notification_shouldqueue_missing.py | reliability | medium | facts | yes | missing/should | review-first |
| npm-dependency-below-secure-version | backend/rules/laravel/npm_dependency_below_secure_version.py | compatibility | high | regex | yes | — | baseline |
| null-filtering-suggestion | backend/rules/laravel/null_filtering_suggestion.py | performance | low | facts | yes | suggestion | review |
| observer-heavy-logic | backend/rules/laravel/observer_heavy_logic.py | architecture | medium | facts | yes | — | baseline |
| obsolete-x-xss-protection-header | backend/rules/laravel/obsolete_x_xss_header.py | security | low | regex | no | — | review-first |
| outside-click-without-keyboard-fallback | backend/rules/react/wcag_apg_ast_rules.py | accessibility | high | AST | yes | — | baseline |
| page-indexability-conflict | backend/rules/react/react_seo_expansion_rules.py | seo | high | regex | yes | — | baseline |
| page-title-missing | backend/rules/react/page_title_missing.py | accessibility | medium | regex | yes | missing | review |
| password-hash-weak-algorithm | backend/rules/laravel/password_hash_weak_algorithm.py | security | critical | regex | yes | — | baseline |
| password-reset-token-hardening-missing | backend/rules/laravel/password_reset_token_hardening_missing.py | security | high | facts | no | missing | review-first |
| path-traversal-file-access | backend/rules/laravel/path_traversal_file_access.py | security | high | regex | yes | — | baseline |
| pcre-redos-risk | backend/rules/php/pcre_redos_risk.py | security | high | regex | yes | — | baseline |
| phi-encryption-missing | backend/rules/laravel/phi_encryption_missing.py | security | medium | regex | no | missing | review-first |
| placeholder-as-label | backend/rules/react/placeholder_as_label.py | accessibility | medium | regex | yes | — | baseline |
| plain-text-sensitive-config | backend/rules/laravel/plain_text_sensitive_config.py | security | critical | regex | yes | — | baseline |
| policy-coverage-on-mutations | backend/rules/laravel/policy_coverage_on_mutations.py | security | high | facts | yes | coverage | review |
| postmessage-receiver-origin-not-verified | backend/rules/react/postmessage_receiver_origin_not_verified.py | security | high | AST | yes | — | baseline |
| prefer-imports | backend/rules/php/prefer_imports.py | maintainability | low | facts | yes | prefer | review |
| props-state-sync-effect-smell | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | medium | AST | yes | — | baseline |
| public-anonymous-mutation-abuse-readiness | backend/rules/laravel/realtime_advisory.py | security | medium | facts | yes | — | baseline |
| public-api-versioning-missing | backend/rules/laravel/public_api_versioning_missing.py | compatibility | medium | facts | yes | missing | review |
| query-key-instability | backend/rules/react/query_key_instability.py | performance | medium | regex | yes | — | baseline |
| queue-job-missing-failure-handling | backend/rules/laravel/queue_job_missing_failure_handling.py | reliability | medium | regex | yes | missing | review |
| raw-sql | backend/rules/php/raw_sql.py | maintainability | low | facts | yes | — | baseline |
| react-event-listener-cleanup-required | backend/rules/react/react_event_listener_cleanup_required.py | react_best_practice | medium | regex | yes | — | baseline |
| react-no-array-index-key | backend/rules/react/no_array_index_key.py | react_best_practice | medium | regex | yes | no_ | review |
| react-no-props-mutation | backend/rules/react/react_no_props_mutation.py | react_best_practice | high | regex | yes | no_ | review |
| react-no-random-key | backend/rules/react/react_no_random_key.py | react_best_practice | medium | regex | yes | no_ | review |
| react-no-state-mutation | backend/rules/react/react_no_state_mutation.py | react_best_practice | high | regex | yes | no_ | review |
| react-parent-child-spacing-overlap | backend/rules/react/react_parent_child_spacing_overlap.py | react_best_practice | medium | AST | yes | — | baseline |
| react-project-structure-consistency | backend/rules/react/project_structure_consistency.py | architecture | medium | facts | yes | consistency/structure | review-first |
| react-side-effects-in-render | backend/rules/react/react_side_effects_in_render.py | react_best_practice | high | AST | yes | — | baseline |
| react-timer-cleanup-required | backend/rules/react/react_timer_cleanup_required.py | react_best_practice | medium | regex | yes | — | baseline |
| react-useeffect-deps | backend/rules/react/useeffect_dependency_array.py | react_best_practice | medium | regex | yes | — | baseline |
| react-useeffect-fetch-without-abort | backend/rules/react/useeffect_fetch_without_abort.py | react_best_practice | medium | regex | yes | — | baseline |
| realtime-config-outside-laravel-config | backend/rules/laravel/realtime_advisory.py | architecture | low | facts | yes | — | baseline |
| realtime-inmemory-state-scalability | backend/rules/laravel/realtime_advisory.py | performance | low | facts | yes | — | baseline |
| redundant-entry | backend/rules/react/redundant_entry.py | accessibility | low | regex | yes | — | baseline |
| ref-access-during-render | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | medium | AST | yes | — | baseline |
| ref-used-as-reactive-state | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | medium | AST | yes | — | baseline |
| registration-missing-registered-event | backend/rules/laravel/registration_missing_registered_event.py | security | medium | regex | yes | missing | review |
| repository-suggestion | backend/rules/laravel/repository_suggestion.py | architecture | low | facts | yes | suggestion | review |
| robots-directive-risk | backend/rules/react/react_seo_expansion_rules.py | seo | medium | regex | yes | — | baseline |
| route-shell-missing-error-boundary | backend/rules/react/route_shell_missing_error_boundary.py | react_best_practice | low | regex | yes | missing | review |
| safe-target-blank | backend/rules/react/safe_target_blank.py | security | high | regex | yes | — | baseline |
| sanctum-token-scope-missing | backend/rules/laravel/sanctum_token_scope_missing.py | security | medium | regex | yes | missing | review |
| security-headers-baseline-missing | backend/rules/laravel/security_headers_baseline_missing.py | security | medium | facts | no | missing | review-first |
| semantic-wrapper-breakage | backend/rules/react/wcag_apg_ast_rules.py | accessibility | medium | AST | yes | — | baseline |
| sensitive-data-logging | backend/rules/laravel/sensitive_data_logging.py | observability | high | regex | yes | — | baseline |
| sensitive-model-appends-risk | backend/rules/laravel/sensitive_model_appends_risk.py | data_integrity | high | facts | yes | — | baseline |
| sensitive-response-cache-control-missing | backend/rules/laravel/sensitive_response_cache_control_missing.py | security | low | facts | yes | missing | review |
| sensitive-route-rate-limit-missing | backend/rules/laravel/sensitive_route_rate_limit_missing.py | security | high | facts | yes | missing | review |
| sensitive-routes-missing-verified-middleware | backend/rules/laravel/sensitive_routes_missing_verified_middleware.py | security | medium | facts | yes | missing | review |
| service-extraction | backend/rules/laravel/service_extraction.py | architecture | medium | facts | yes | — | baseline |
| service-provider-heavy-boot | backend/rules/laravel/service_provider_heavy_boot.py | architecture | high | regex | no | — | review-first |
| session-fixation-regenerate-missing | backend/rules/laravel/session_fixation_regenerate_missing.py | security | high | regex | yes | missing | review |
| signed-routes-missing-signature-middleware | backend/rules/laravel/signed_routes_missing_signature_middleware.py | security | high | facts | yes | missing | review |
| skip-link-missing | backend/rules/react/skip_link_missing.py | accessibility | high | regex | yes | missing | review |
| sql-injection-risk | backend/rules/php/sql_injection_risk.py | security | medium | facts | yes | — | baseline |
| ssrf-risk-http-client | backend/rules/laravel/ssrf_risk_http_client.py | security | high | regex | yes | — | baseline |
| stale-closure-in-listener | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | medium | AST | yes | — | baseline |
| stale-closure-in-timer | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | medium | AST | yes | — | baseline |
| state-update-in-render | backend/rules/react/state_update_in_render.py | react_best_practice | high | AST | yes | — | baseline |
| static-helper-abuse | backend/rules/php/static_helper_abuse.py | architecture | medium | facts | no | — | review-first |
| status-message-announcement | backend/rules/react/status_message_announcement.py | accessibility | medium | regex | yes | — | baseline |
| storage-paths-not-in-gitignore | backend/rules/devops/storage_paths_not_in_gitignore.py | operations | high | facts | yes | — | baseline |
| string-concat-in-loop | backend/rules/php/string_concat_in_loop.py | performance | high | regex | no | — | review-first |
| suspense-fallback-missing | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | medium | AST | yes | missing | review |
| synchronous-mail-in-request | backend/rules/laravel/synchronous_mail_in_request.py | reliability | medium | regex | no | — | review-first |
| table-missing-headers | backend/rules/react/table_missing_headers.py | accessibility | high | regex | no | missing | review-first |
| tailwind-appearance-none-risk | backend/rules/react/css_tailwind_accessibility_rules.py | accessibility | medium | regex | yes | — | baseline |
| tailwind-arbitrary-layout-size | backend/rules/react/css_tailwind_best_practice_rules.py | react_best_practice | low | regex | yes | — | baseline |
| tailwind-arbitrary-radius-shadow | backend/rules/react/css_tailwind_best_practice_rules.py | react_best_practice | low | regex | yes | — | baseline |
| tailwind-arbitrary-spacing | backend/rules/react/css_tailwind_best_practice_rules.py | react_best_practice | medium | regex | yes | — | baseline |
| tailwind-arbitrary-text-size | backend/rules/react/css_tailwind_best_practice_rules.py | react_best_practice | medium | regex | yes | — | baseline |
| tailwind-arbitrary-value-overuse | backend/rules/react/css_tailwind_best_practice_rules.py | react_best_practice | medium | regex | yes | — | baseline |
| tailwind-motion-reduce-missing | backend/rules/react/css_tailwind_accessibility_rules.py | accessibility | medium | regex | yes | missing | review |
| tenant-access-middleware-missing | backend/rules/laravel/tenant_access_middleware_missing.py | security | high | facts | yes | missing | review |
| tenant-global-scope-missing | backend/rules/laravel/tenant_global_scope_missing.py | data_integrity | high | facts | no | missing | review-first |
| tenant-scope-enforcement | backend/rules/laravel/tenant_scope_enforcement.py | data_integrity | high | regex | yes | — | baseline |
| test-coverage-ratio | backend/rules/php/test_coverage_ratio.py | maintainability | low | facts | no | coverage | review-first |
| test-no-database-trait | backend/rules/laravel/test_no_database_trait.py | data_integrity | medium | regex | yes | no_ | review |
| tests-missing | backend/rules/php/tests_missing.py | maintainability | medium | facts | yes | missing | review |
| timing-attack-token-comparison | backend/rules/laravel/timing_attack_token_comparison.py | security | high | regex | yes | — | baseline |
| token-storage-insecure-localstorage | backend/rules/react/token_storage_insecure_localstorage.py | security | high | regex | yes | — | baseline |
| too-many-dependencies | backend/rules/php/too_many_dependencies.py | maintainability | medium | facts | yes | — | baseline |
| touch-target-size | backend/rules/react/touch_target_size.py | accessibility | medium | regex | yes | — | baseline |
| transaction-required-for-multi-write | backend/rules/laravel/transaction_required_for_multi_write.py | architecture | high | facts | yes | — | baseline |
| typescript-type-check | backend/rules/react/typescript_type_check.py | react_best_practice | high | facts | yes | — | baseline |
| unhandled-promise-in-handler | backend/rules/react/unhandled_promise_in_handler.py | react_best_practice | high | regex | no | — | review-first |
| unsafe-async-handler-without-guard | backend/rules/react/unsafe_async_handler_without_guard.py | react_best_practice | medium | regex | yes | — | baseline |
| unsafe-csp-policy | backend/rules/laravel/unsafe_csp_policy.py | security | high | regex | yes | — | baseline |
| unsafe-eval | backend/rules/php/unsafe_eval.py | security | high | facts | yes | — | baseline |
| unsafe-external-redirect | backend/rules/laravel/unsafe_external_redirect.py | security | high | regex | yes | — | baseline |
| unsafe-file-include-variable | backend/rules/php/unsafe_file_include_variable.py | security | critical | regex | yes | — | baseline |
| unsafe-file-upload | backend/rules/laravel/unsafe_file_upload.py | security | high | facts | yes | — | baseline |
| unsafe-redirect | backend/rules/laravel/unsafe_redirect.py | security | high | regex | yes | — | baseline |
| unsafe-unserialize | backend/rules/php/unsafe_unserialize.py | security | high | facts | yes | — | baseline |
| unstable-react-key | backend/rules/react/advanced_frontend_props.py | react_best_practice | high | regex | yes | — | baseline |
| unthrottled-scroll-resize-handler | backend/rules/react/unthrottled_scroll_resize_handler.py | performance | high | regex | no | — | review-first |
| unused-private-method | backend/rules/php/unused_private_method.py | maintainability | low | facts | yes | — | baseline |
| unused-service-class | backend/rules/laravel/unused_service_class.py | maintainability | low | facts | yes | — | baseline |
| unvalidated-login-redirect | backend/rules/laravel/unvalidated_login_redirect.py | security | high | regex | no | — | review-first |
| upload-mime-extension-mismatch | backend/rules/laravel/upload_mime_extension_mismatch.py | security | high | regex | yes | — | baseline |
| upload-size-limit-missing | backend/rules/laravel/upload_size_limit_missing.py | security | medium | regex | yes | missing | review |
| url-validation-protocol-bypass | backend/rules/laravel/url_validation_protocol_bypass.py | security | high | regex | no | — | review-first |
| usecallback-ast | backend/rules/react/usecallback_ast.py | react_best_practice | medium | AST | yes | — | baseline |
| usecallback-overuse | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | low | AST | yes | — | baseline |
| useeffect-cleanup-missing | backend/rules/react/useeffect_cleanup_missing.py | react_best_practice | medium | regex | yes | missing | review |
| useless-suspense-boundary | backend/rules/react/useless_suspense_boundary.py | react_best_practice | low | regex | yes | — | baseline |
| usememo-ast | backend/rules/react/usememo_ast.py | react_best_practice | medium | AST | yes | — | baseline |
| usememo-overuse | backend/rules/react/react_gap_expansion_rules.py | react_best_practice | low | AST | yes | — | baseline |
| user-model-missing-must-verify-email | backend/rules/laravel/user_model_missing_must_verify_email.py | security | medium | regex | yes | missing | review |
| video-missing-captions | backend/rules/react/video_missing_captions.py | accessibility | medium | regex | no | missing | review-first |
| vite-chunk-config-missing | backend/rules/react/vite_chunk_config_missing.py | performance | low | regex | no | missing | review-first |
| weak-password-policy-validation | backend/rules/laravel/weak_password_policy_validation.py | security | medium | regex | yes | — | baseline |
| webhook-replay-protection-missing | backend/rules/laravel/webhook_replay_protection_missing.py | security | high | facts | yes | missing | review |
| webhook-signature-missing | backend/rules/laravel/webhook_signature_missing.py | security | high | facts | yes | missing | review |
| webhook-signature-parameter-unused | backend/rules/laravel/webhook_signature_parameter_unused.py | security | critical | regex | no | — | review-first |
| websocket-handler-integration-tests-missing | backend/rules/laravel/realtime_advisory.py | maintainability | low | facts | yes | missing | review |
| window-any-typing | backend/rules/react/window_any_typing.py | react_best_practice | low | regex | no | — | review-first |
| xml-xxe-risk | backend/rules/laravel/xml_xxe_risk.py | security | high | facts | yes | — | baseline |
| zip-bomb-risk | backend/rules/laravel/zip_bomb_risk.py | security | high | facts | yes | — | baseline |

## Catalog limitations

- This snapshot does not measure false-positive rates because no labeled project corpus was supplied.
- Static names, default severity, and test-string references cannot establish semantic accuracy.
- Dynamic severity/classification, profile overrides, and project-context behavior require runtime fixtures.
- Regenerate this catalog after registry or rule-module changes; do not hand-edit inventory rows.

## Next catalog task

Build the labeled corpus and replace heuristic review tiers with evidence-backed statuses: unreviewed, validated, tune, duplicate, deprecate, or blocked.
