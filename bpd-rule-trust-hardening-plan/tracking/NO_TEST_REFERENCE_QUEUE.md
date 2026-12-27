# No-Test-Reference Queue

Generated from the supplied catalog. `no` means the rule ID was not referenced under backend/tests in the snapshot; it does not prove there is zero indirect coverage.

| Rule ID | Severity | Evidence | Review tier | Category | Source |
|---|---|---|---|---|---|
| `high-privilege-action-missing-authorization` | critical | regex | review-first | security | `backend/rules/laravel/high_privilege_action_missing_authorization.py` |
| `webhook-signature-parameter-unused` | critical | regex | review-first | security | `backend/rules/laravel/webhook_signature_parameter_unused.py` |
| `api-debug-trace-leak` | high | regex | review-first | observability | `backend/rules/laravel/api_debug_trace_leak.py` |
| `array-unpacking-in-loop` | high | regex | review-first | performance | `backend/rules/php/array_unpacking_in_loop.py` |
| `business-logic-in-migration` | high | regex | review-first | data_integrity | `backend/rules/laravel/business_logic_in_migration.py` |
| `cache-stampede-risk` | high | regex | review-first | reliability | `backend/rules/laravel/cache_stampede_risk.py` |
| `client-side-auth-only` | high | regex | review-first | security | `backend/rules/react/client_side_auth_only.py` |
| `exception-swallowing` | high | regex | review-first | maintainability | `backend/rules/php/exception_swallowing.py` |
| `form-double-submit` | high | regex | review-first | react_best_practice | `backend/rules/react/form_double_submit.py` |
| `laravel-sql-injection-risk` | high | regex | review-first | security | `backend/rules/laravel/sql_injection_risk.py` |
| `malformed-authorization-call` | high | regex | review-first | security | `backend/rules/laravel/malformed_authorization_call.py` |
| `missing-error-boundary-general` | high | regex | review-first | react_best_practice | `backend/rules/react/missing_error_boundary_general.py` |
| `missing-fieldset-legend` | high | regex | review-first | accessibility | `backend/rules/react/missing_fieldset_legend.py` |
| `mutable-global-state` | high | regex | review-first | maintainability | `backend/rules/php/mutable_global_state.py` |
| `password-reset-token-hardening-missing` | high | facts | review-first | security | `backend/rules/laravel/password_reset_token_hardening_missing.py` |
| `service-provider-heavy-boot` | high | regex | review-first | architecture | `backend/rules/laravel/service_provider_heavy_boot.py` |
| `string-concat-in-loop` | high | regex | review-first | performance | `backend/rules/php/string_concat_in_loop.py` |
| `table-missing-headers` | high | regex | review-first | accessibility | `backend/rules/react/table_missing_headers.py` |
| `tenant-global-scope-missing` | high | facts | review-first | data_integrity | `backend/rules/laravel/tenant_global_scope_missing.py` |
| `unhandled-promise-in-handler` | high | regex | review-first | react_best_practice | `backend/rules/react/unhandled_promise_in_handler.py` |
| `unthrottled-scroll-resize-handler` | high | regex | review-first | performance | `backend/rules/react/unthrottled_scroll_resize_handler.py` |
| `unvalidated-login-redirect` | high | regex | review-first | security | `backend/rules/laravel/unvalidated_login_redirect.py` |
| `url-validation-protocol-bypass` | high | regex | review-first | security | `backend/rules/laravel/url_validation_protocol_bypass.py` |
| `animation-no-pause-control` | medium | regex | review-first | accessibility | `backend/rules/react/animation_no_pause_control.py` |
| `bulk-insert-missing` | medium | regex | review-first | performance | `backend/rules/php/bulk_insert_missing.py` |
| `chunk-missing-for-large-datasets` | medium | regex | review-first | reliability | `backend/rules/laravel/chunk_missing_for_large_datasets.py` |
| `ci-cd-hardening-missing` | medium | facts | review-first | operations | `backend/rules/devops/ci_cd_hardening_missing.py` |
| `config-in-loop` | medium | facts | review-first | performance | `backend/rules/php/config_in_loop.py` |
| `focus-lost-on-route-change` | medium | regex | review-first | accessibility | `backend/rules/react/focus_lost_on_route_change.py` |
| `heavy-logic-in-routes` | medium | regex | review-first | architecture | `backend/rules/laravel/heavy_logic_in_routes.py` |
| `input-debounce-missing` | medium | regex | review-first | performance | `backend/rules/react/input_debounce_missing.py` |
| `loose-default-object-prop` | medium | regex | review-first | react_best_practice | `backend/rules/react/advanced_frontend_props.py` |
| `missing-circuit-breaker` | medium | regex | review-first | reliability | `backend/rules/laravel/missing_circuit_breaker.py` |
| `missing-health-check-endpoint` | medium | facts | review-first | observability | `backend/rules/laravel/missing_health_check_endpoint.py` |
| `missing-list-virtualization` | medium | regex | review-first | performance | `backend/rules/react/missing_list_virtualization.py` |
| `missing-model-factory` | medium | facts | review-first | data_integrity | `backend/rules/laravel/missing_model_factory.py` |
| `missing-null-guard-after-relation-load` | medium | regex | review-first | data_integrity | `backend/rules/laravel/missing_null_guard_after_relation_load.py` |
| `missing-strict-types` | medium | regex | review-first | compatibility | `backend/rules/php/missing_strict_types.py` |
| `missing-type-declarations` | medium | regex | review-first | maintainability | `backend/rules/php/missing_type_declarations.py` |
| `phi-encryption-missing` | medium | regex | review-first | security | `backend/rules/laravel/phi_encryption_missing.py` |
| `security-headers-baseline-missing` | medium | facts | review-first | security | `backend/rules/laravel/security_headers_baseline_missing.py` |
| `static-helper-abuse` | medium | facts | review-first | architecture | `backend/rules/php/static_helper_abuse.py` |
| `synchronous-mail-in-request` | medium | regex | review-first | reliability | `backend/rules/laravel/synchronous_mail_in_request.py` |
| `video-missing-captions` | medium | regex | review-first | accessibility | `backend/rules/react/video_missing_captions.py` |
| `composite-index-on-tenant-models` | low | facts | review-first | data_integrity | `backend/rules/laravel/composite_index_on_tenant_models.py` |
| `controller-inheritance-inconsistency` | low | facts | review-first | architecture | `backend/rules/laravel/controller_inheritance_inconsistency.py` |
| `date-format-missing-cast` | low | regex | review-first | data_integrity | `backend/rules/laravel/date_format_missing_cast.py` |
| `missing-domain-event` | low | regex | review-first | architecture | `backend/rules/laravel/missing_domain_event.py` |
| `obsolete-x-xss-protection-header` | low | regex | review-first | security | `backend/rules/laravel/obsolete_x_xss_header.py` |
| `test-coverage-ratio` | low | facts | review-first | maintainability | `backend/rules/php/test_coverage_ratio.py` |
| `vite-chunk-config-missing` | low | regex | review-first | performance | `backend/rules/react/vite_chunk_config_missing.py` |
| `window-any-typing` | low | regex | review-first | react_best_practice | `backend/rules/react/window_any_typing.py` |
