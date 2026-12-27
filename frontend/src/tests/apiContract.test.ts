import { describe, expect, it } from "vitest";
import {
  Category,
  FindingClassification,
  Severity,
  type ActionItem,
  type CategoryScore,
  type Finding,
  type QualityScores,
  type ScanReport,
  type SuppressionListResult,
  type SuppressionResult,
  type TriageItem,
} from "@/types/api";
import { ApiError, extractApiErrorDetails, extractApiErrorMessage } from "@/lib/api";

describe("API to UI Contract Specifications", () => {
  describe("Enums & Classifications", () => {
    it("exports complete 16 Categories matching backend schema", () => {
      expect(Category.ARCHITECTURE).toBe("architecture");
      expect(Category.DRY).toBe("dry");
      expect(Category.LARAVEL_BEST_PRACTICE).toBe("laravel_best_practice");
      expect(Category.COMPLEXITY).toBe("complexity");
      expect(Category.SECURITY).toBe("security");
      expect(Category.ACCESSIBILITY).toBe("accessibility");
      expect(Category.MAINTAINABILITY).toBe("maintainability");
      expect(Category.VALIDATION).toBe("validation");
      expect(Category.PERFORMANCE).toBe("performance");
      expect(Category.REACT_BEST_PRACTICE).toBe("react_best_practice");
      expect(Category.DATA_INTEGRITY).toBe("data_integrity");
      expect(Category.OBSERVABILITY).toBe("observability");
      expect(Category.OPERATIONS).toBe("operations");
      expect(Category.RELIABILITY).toBe("reliability");
      expect(Category.SEO).toBe("seo");
      expect(Category.COMPATIBILITY).toBe("compatibility");
      expect(Object.keys(Category)).toHaveLength(16);
    });

    it("exports complete Severities matching backend schema", () => {
      expect(Severity.CRITICAL).toBe("critical");
      expect(Severity.HIGH).toBe("high");
      expect(Severity.MEDIUM).toBe("medium");
      expect(Severity.LOW).toBe("low");
      expect(Severity.INFO).toBe("info");
      expect(Object.keys(Severity)).toHaveLength(5);
    });

    it("exports FindingClassification constants matching backend schema", () => {
      expect(FindingClassification.DEFECT).toBe("defect");
      expect(FindingClassification.RISK).toBe("risk");
      expect(FindingClassification.ADVISORY).toBe("advisory");
      expect(Object.keys(FindingClassification)).toHaveLength(3);
    });
  });

  describe("ScanReport & Score Contracts", () => {
    it("preserves authoritative QualityScores without client-side recalculation", () => {
      const scores: QualityScores = {
        overall: 84.5,
        grade: "B",
        architecture: 75.0,
        dry: 90.0,
        laravel: 85.0,
        react: 95.0,
        complexity: 80.0,
        security: 90.0,
        maintainability: 82.0,
        validation: 88.0,
        performance: 70.0,
      };

      expect(scores.overall).toBe(84.5);
      expect(scores.grade).toBe("B");
      expect(scores.performance).toBe(70.0);
    });

    it("handles CategoryScore with null score for zero-weighted categories", () => {
      const categoryScore: CategoryScore = {
        category: "seo",
        score: null,
        raw_score: 100.0,
        weight: 0,
        has_weight: false,
        finding_count: 0,
      };

      expect(categoryScore.score).toBeNull();
      expect(categoryScore.has_weight).toBe(false);
    });

    it("conforms to ScanReport and Finding contract", () => {
      const finding: Finding = {
        id: "finding_1",
        fingerprint: "fp_999",
        rule_id: "laravel_query_in_loop",
        title: "Query in loop",
        description: "Eloquent call in loop causes N+1 queries",
        severity: Severity.HIGH,
        category: Category.PERFORMANCE,
        file: "app/Services/UserService.php",
        line_start: 45,
        why_it_matters: "Severe latency degradation",
        suggested_fix: "Eager load with()",
        classification: FindingClassification.DEFECT,
      };

      const report: ScanReport = {
        id: "job_xyz",
        project_path: "/project",
        scanned_at: "2026-09-15T00:00:00Z",
        duration_ms: 120,
        files_scanned: 15,
        classes_found: 8,
        methods_found: 30,
        scores: {
          overall: 92,
          grade: "A",
          architecture: 90,
          dry: 95,
          laravel: 90,
          react: 100,
          complexity: 92,
          security: 95,
          maintainability: 90,
          validation: 95,
          performance: 85,
        },
        findings: [finding],
        findings_by_file: { "app/Services/UserService.php": [finding.id] },
        findings_by_category: { performance: [finding.id] },
        findings_by_severity: { high: 1 },
        file_summaries: [],
        summary: "Scan completed with 1 defect",
      };

      expect(report.id).toBe("job_xyz");
      expect(report.findings[0].classification).toBe("defect");
    });
  });

  describe("Triage & Action Plan Contracts", () => {
    it("conforms to backend TriageItem priority schema", () => {
      const triageItem: TriageItem = {
        id: "triage_1",
        rule_id: "raw_sql_injection",
        category: "security",
        title: "Potential raw SQL query detected",
        strategy: "risky",
        recommendation: "fix_now",
        impact: 10.0,
        risk: 9.0,
        effort: 2.0,
        context_multiplier: 1.2,
        triage_score: 108.0,
        rationale: "Critical security vulnerability in user input flow",
        max_severity: Severity.CRITICAL,
        classification: FindingClassification.DEFECT,
        finding_fingerprints: ["fp_123456"],
        files: ["app/Http/Controllers/OrderController.php"],
      };

      expect(triageItem.recommendation).toBe("fix_now");
      expect(triageItem.classification).toBe("defect");
      expect(triageItem.triage_score).toBe(108.0);
      expect(triageItem.finding_fingerprints).toContain("fp_123456");
    });

    it("conforms to backend ActionItem priority schema", () => {
      const actionItem: ActionItem = {
        id: "action_1",
        rule_id: "n_plus_one_query",
        category: "performance",
        title: "Potential N+1 query loop",
        priority: 7.5,
        max_severity: Severity.HIGH,
        classification: FindingClassification.RISK,
        finding_fingerprints: ["fp_789012"],
        files: ["app/Http/Controllers/UserController.php"],
      };

      expect(actionItem.priority).toBe(7.5);
      expect(actionItem.classification).toBe("risk");
    });
  });

  describe("Suppression Contracts", () => {
    it("validates SuppressionResult and SuppressionListResult structures", () => {
      const result: SuppressionResult = {
        id: "suppr_001",
        rule_id: "laravel_env_outside_config",
        file_pattern: "database/seeders/*",
        line_start: null,
        line_end: null,
        reason: "Seeders are allowed local environment access",
        until: "2027-01-01T00:00:00Z",
        created_at: "2026-09-15T00:00:00Z",
        created_by: "auditor",
      };

      const listResult: SuppressionListResult = {
        suppressions: [result],
        total: 1,
      };

      expect(listResult.total).toBe(1);
      expect(listResult.suppressions[0].id).toBe("suppr_001");
      expect(listResult.suppressions[0].reason).toContain("Seeders");
    });
  });

  describe("Error Payload Contracts & Diagnostic ID", () => {
    it("extracts diagnostic_id and appends to formatted error message", () => {
      const payload = {
        detail: "An unexpected server error occurred.",
        diagnostic_id: "diag-abc-789",
      };

      const { message, diagnosticId } = extractApiErrorDetails(payload);
      expect(diagnosticId).toBe("diag-abc-789");
      expect(message).toBe("An unexpected server error occurred. (Diagnostic ID: diag-abc-789)");
      expect(extractApiErrorMessage(payload)).toBe("An unexpected server error occurred. (Diagnostic ID: diag-abc-789)");
    });

    it("extracts validation errors array into clear string", () => {
      const payload = {
        detail: [
          { loc: ["body", "path"], msg: "Path is required." },
          { loc: ["body", "ruleset"], msg: "Invalid profile name." },
        ],
      };

      const { message, diagnosticId } = extractApiErrorDetails(payload);
      expect(diagnosticId).toBeNull();
      expect(message).toBe("body.path: Path is required.; body.ruleset: Invalid profile name.");
    });

    it("creates ApiError with status, diagnosticId, and original payload", () => {
      const error = new ApiError("Failed to fetch scan report (Diagnostic ID: 99a1b2)", 500, "99a1b2", {
        detail: "Failed to fetch scan report",
        diagnostic_id: "99a1b2",
      });

      expect(error).toBeInstanceOf(Error);
      expect(error.name).toBe("ApiError");
      expect(error.status).toBe(500);
      expect(error.diagnosticId).toBe("99a1b2");
      expect(error.message).toContain("Diagnostic ID: 99a1b2");
    });
  });
});
