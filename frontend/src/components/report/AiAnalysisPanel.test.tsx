import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { vi } from "vitest";

import { AiAnalysisPanel } from "@/components/report/AiAnalysisPanel";

const getAiStatusMock = vi.fn();
const getLatestAiAnalysisMock = vi.fn();
const getAiModelsMock = vi.fn();
const runAiAnalysisMock = vi.fn();

vi.mock("@/lib/api", () => ({
  ApiClient: {
    getAiStatus: (...args: unknown[]) => getAiStatusMock(...args),
    getLatestAiAnalysis: (...args: unknown[]) => getLatestAiAnalysisMock(...args),
    getAiModels: (...args: unknown[]) => getAiModelsMock(...args),
    runAiAnalysis: (...args: unknown[]) => runAiAnalysisMock(...args),
  },
}));

describe("AiAnalysisPanel", () => {
  beforeEach(() => {
    getAiStatusMock.mockResolvedValue({
      configured: true,
      provider: "opencode-zen",
      model: "big-pickle",
      endpoint: "https://opencode.ai/zen/v1/chat/completions",
      models_endpoint: "https://opencode.ai/zen/v1/models",
      allowed_models: ["big-pickle"],
      external_data_requires_consent: true,
      source_upload_requires_consent: true,
      privacy_notice: "Big Pickle data may be used to improve the model during its free period.",
      configuration_error: null,
    });
    getLatestAiAnalysisMock.mockRejectedValue(new Error("No previous audit"));
    getAiModelsMock.mockResolvedValue({ models: [{ id: "big-pickle", name: "Big Pickle" }], count: 1 });
    runAiAnalysisMock.mockResolvedValue({
      job_id: "scan_1",
      provider: "opencode-zen",
      model: "big-pickle",
      generated_at: "2026-07-15T10:00:00Z",
      analysis_quality: "complete",
      cached: false,
      source_shared: true,
      summary: ["Big Pickle assessed 1 of 1 selected finding(s) across 1 source file(s)."],
      decisions: [
        {
          fingerprint: "fp-1",
          rule_id: "example-rule",
          file: "app/Example.php",
          line: 10,
          severity: "high",
          classification: "defect",
          verdict: "fix",
          confidence: "high",
          summary: "The evidence supports a real issue.",
          evidence: ["Exact supplied evidence"],
          rationale: "The source and rule evidence agree.",
          recommended_action: "Apply the scoped fix.",
          origin: "model",
        },
      ],
      patterns: [],
      warnings: [],
      coverage: {
        total_findings: 1,
        selected_findings: 1,
        model_assessed_findings: 1,
        not_assessed_findings: 0,
        omitted_findings: 0,
        source_files_included: 1,
        source_snippets_included: 1,
        source_snippets_omitted: 0,
        redactions_applied: 0,
        batches_total: 1,
        batches_succeeded: 1,
        batches_failed: 0,
      },
      usage: {},
      analysis: "Complete.",
    });
  });

  it("requires source-upload approval and calls the real AI endpoint client", async () => {
    render(<AiAnalysisPanel jobId="scan_1" />);

    expect(await screen.findByText("Configured")).toBeInTheDocument();
    const runButton = screen.getByRole("button", { name: /Run AI audit/i });
    expect(runButton).toBeDisabled();

    fireEvent.click(screen.getByRole("checkbox", { name: /I approve external AI data sharing/i }));
    expect(runButton).toBeEnabled();
    fireEvent.click(runButton);

    await waitFor(() => {
      expect(runAiAnalysisMock).toHaveBeenCalledWith(
        "scan_1",
        expect.objectContaining({
          model: "big-pickle",
          include_source: true,
          external_data_acknowledged: true,
          source_upload_acknowledged: true,
          detect_false_positives: true,
        }),
      );
    });
    expect(await screen.findByText("Complete coverage")).toBeInTheDocument();
    expect(screen.getByText("The evidence supports a real issue.")).toBeInTheDocument();
  });
});
