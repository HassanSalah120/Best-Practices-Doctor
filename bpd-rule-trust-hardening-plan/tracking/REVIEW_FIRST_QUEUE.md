# Review-First Queue

Generated from the supplied 2026-09-13 rule catalog. Review in severity order; this queue is triage, not a false-positive verdict.

| Rule ID | Severity | Evidence | Test ref | Category | Source |
|---|---|---|---|---|---|
| `high-privilege-action-missing-authorization` | critical | regex | no | security | `backend/rules/laravel/high_privilege_action_missing_authorization.py` |
| `webhook-signature-parameter-unused` | critical | regex | no | security | `backend/rules/laravel/webhook_signature_parameter_unused.py` |
| `password-reset-token-hardening-missing` | high | facts | no | security | `backend/rules/laravel/password_reset_token_hardening_missing.py` |
| `tenant-global-scope-missing` | high | facts | no | data_integrity | `backend/rules/laravel/tenant_global_scope_missing.py` |
| `api-debug-trace-leak` | high | regex | no | observability | `backend/rules/laravel/api_debug_trace_leak.py` |
| `array-unpacking-in-loop` | high | regex | no | performance | `backend/rules/php/array_unpacking_in_loop.py` |
| `business-logic-in-migration` | high | regex | no | data_integrity | `backend/rules/laravel/business_logic_in_migration.py` |
| `cache-stampede-risk` | high | regex | no | reliability | `backend/rules/laravel/cache_stampede_risk.py` |
| `client-side-auth-only` | high | regex | no | security | `backend/rules/react/client_side_auth_only.py` |
| `exception-swallowing` | high | regex | no | maintainability | `backend/rules/php/exception_swallowing.py` |
| `form-double-submit` | high | regex | no | react_best_practice | `backend/rules/react/form_double_submit.py` |
| `laravel-sql-injection-risk` | high | regex | no | security | `backend/rules/laravel/sql_injection_risk.py` |
| `malformed-authorization-call` | high | regex | no | security | `backend/rules/laravel/malformed_authorization_call.py` |
| `missing-error-boundary-general` | high | regex | no | react_best_practice | `backend/rules/react/missing_error_boundary_general.py` |
| `missing-fieldset-legend` | high | regex | no | accessibility | `backend/rules/react/missing_fieldset_legend.py` |
| `mutable-global-state` | high | regex | no | maintainability | `backend/rules/php/mutable_global_state.py` |
| `service-provider-heavy-boot` | high | regex | no | architecture | `backend/rules/laravel/service_provider_heavy_boot.py` |
| `string-concat-in-loop` | high | regex | no | performance | `backend/rules/php/string_concat_in_loop.py` |
| `table-missing-headers` | high | regex | no | accessibility | `backend/rules/react/table_missing_headers.py` |
| `unhandled-promise-in-handler` | high | regex | no | react_best_practice | `backend/rules/react/unhandled_promise_in_handler.py` |
| `unthrottled-scroll-resize-handler` | high | regex | no | performance | `backend/rules/react/unthrottled_scroll_resize_handler.py` |
| `unvalidated-login-redirect` | high | regex | no | security | `backend/rules/laravel/unvalidated_login_redirect.py` |
| `url-validation-protocol-bypass` | high | regex | no | security | `backend/rules/laravel/url_validation_protocol_bypass.py` |
| `ci-cd-hardening-missing` | medium | facts | no | operations | `backend/rules/devops/ci_cd_hardening_missing.py` |
| `config-in-loop` | medium | facts | no | performance | `backend/rules/php/config_in_loop.py` |
| `listener-shouldqueue-missing-for-io-bound-handler` | medium | facts | yes | reliability | `backend/rules/laravel/listener_shouldqueue_missing_for_io_bound_handler.py` |
| `missing-health-check-endpoint` | medium | facts | no | observability | `backend/rules/laravel/missing_health_check_endpoint.py` |
| `missing-model-factory` | medium | facts | no | data_integrity | `backend/rules/laravel/missing_model_factory.py` |
| `notification-shouldqueue-missing` | medium | facts | yes | reliability | `backend/rules/laravel/notification_shouldqueue_missing.py` |
| `react-project-structure-consistency` | medium | facts | yes | architecture | `backend/rules/react/project_structure_consistency.py` |
| `security-headers-baseline-missing` | medium | facts | no | security | `backend/rules/laravel/security_headers_baseline_missing.py` |
| `static-helper-abuse` | medium | facts | no | architecture | `backend/rules/php/static_helper_abuse.py` |
| `animation-no-pause-control` | medium | regex | no | accessibility | `backend/rules/react/animation_no_pause_control.py` |
| `bulk-insert-missing` | medium | regex | no | performance | `backend/rules/php/bulk_insert_missing.py` |
| `chunk-missing-for-large-datasets` | medium | regex | no | reliability | `backend/rules/laravel/chunk_missing_for_large_datasets.py` |
| `focus-lost-on-route-change` | medium | regex | no | accessibility | `backend/rules/react/focus_lost_on_route_change.py` |
| `heavy-logic-in-routes` | medium | regex | no | architecture | `backend/rules/laravel/heavy_logic_in_routes.py` |
| `input-debounce-missing` | medium | regex | no | performance | `backend/rules/react/input_debounce_missing.py` |
| `loose-default-object-prop` | medium | regex | no | react_best_practice | `backend/rules/react/advanced_frontend_props.py` |
| `missing-circuit-breaker` | medium | regex | no | reliability | `backend/rules/laravel/missing_circuit_breaker.py` |
| `missing-list-virtualization` | medium | regex | no | performance | `backend/rules/react/missing_list_virtualization.py` |
| `missing-null-guard-after-relation-load` | medium | regex | no | data_integrity | `backend/rules/laravel/missing_null_guard_after_relation_load.py` |
| `missing-strict-types` | medium | regex | no | compatibility | `backend/rules/php/missing_strict_types.py` |
| `missing-type-declarations` | medium | regex | no | maintainability | `backend/rules/php/missing_type_declarations.py` |
| `no-inline-hooks` | medium | regex | yes | react_best_practice | `backend/rules/react/no_inline_hooks.py` |
| `no-inline-services` | medium | regex | yes | react_best_practice | `backend/rules/react/no_inline_services.py` |
| `no-inline-types` | medium | regex | yes | react_best_practice | `backend/rules/react/no_inline_types.py` |
| `phi-encryption-missing` | medium | regex | no | security | `backend/rules/laravel/phi_encryption_missing.py` |
| `synchronous-mail-in-request` | medium | regex | no | reliability | `backend/rules/laravel/synchronous_mail_in_request.py` |
| `video-missing-captions` | medium | regex | no | accessibility | `backend/rules/react/video_missing_captions.py` |
| `action-class-naming-consistency` | low | facts | yes | architecture | `backend/rules/laravel/action_class_naming_consistency.py` |
| `composite-index-on-tenant-models` | low | facts | no | data_integrity | `backend/rules/laravel/composite_index_on_tenant_models.py` |
| `controller-inheritance-inconsistency` | low | facts | no | architecture | `backend/rules/laravel/controller_inheritance_inconsistency.py` |
| `test-coverage-ratio` | low | facts | no | maintainability | `backend/rules/php/test_coverage_ratio.py` |
| `date-format-missing-cast` | low | regex | no | data_integrity | `backend/rules/laravel/date_format_missing_cast.py` |
| `missing-domain-event` | low | regex | no | architecture | `backend/rules/laravel/missing_domain_event.py` |
| `obsolete-x-xss-protection-header` | low | regex | no | security | `backend/rules/laravel/obsolete_x_xss_header.py` |
| `vite-chunk-config-missing` | low | regex | no | performance | `backend/rules/react/vite_chunk_config_missing.py` |
| `window-any-typing` | low | regex | no | react_best_practice | `backend/rules/react/window_any_typing.py` |
