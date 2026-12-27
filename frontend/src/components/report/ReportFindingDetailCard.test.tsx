import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";

import { ReportFindingDetailCard } from "@/components/report/ReportFindingDetailCard";
import type { Finding } from "@/types/api";

const semanticFinding: Finding = {
  id: "finding_semantic",
  fingerprint: "abc123",
  rule_id: "missing-inventory-lock-on-decrement",
  title: "Inventory decrement without pessimistic lock",
  description: "Inventory stock is decremented without lockForUpdate.",
  severity: "high",
  category: "architecture",
  file: "app/Services/CheckoutService.php",
  line_start: 42,
  context: "decrement:stock",
  suggested_fix: "Use lockForUpdate before decrementing stock.",
  why_it_matters: "Concurrent requests can oversell inventory.",
  confidence: 0.85,
  evidence_signals: ["sink_field=stock", "has_lock=false"],
  metadata: {
    analysis_contract: "semantic",
    analysis_context_file: "app/Services/CheckoutService.php",
    evidence_trace_ids: ["trace_sink_stock"],
    trace_quality: "trace-backed",
    confidence_basis: "Semantic evidence trace available for this rule decision.",
    false_positive_guidance: "Review the source, propagation, guard, and sink trace before changing code.",
    evidence_traces: [
      {
        id: "trace_sink_stock",
        kind: "inventory_sink",
        line: 42,
        summary: "inventory decrement sink targets stock",
        signals: ["domain=inventory", "operation=decrement"],
        target: "stock",
      },
    ],
    rule_decision: {
      has_inventory_sink: true,
      has_lock: false,
    },
  },
};

describe("ReportFindingDetailCard", () => {
  it("renders semantic trace evidence and analysis contract metadata", () => {
    render(<ReportFindingDetailCard findings={[semanticFinding]} onOpenPrompt={vi.fn()} />);

    expect(screen.getByText("semantic")).toBeInTheDocument();
    expect(screen.getByText("trace-backed")).toBeInTheDocument();
    expect(screen.getByText(/Semantic trace/i)).toBeInTheDocument();
    expect(screen.getByText(/inventory decrement sink targets stock/i)).toBeInTheDocument();
    expect(screen.getByText(/Semantic evidence trace available/i)).toBeInTheDocument();
    expect(screen.getByText(/Review the source, propagation, guard, and sink trace/i)).toBeInTheDocument();
  });

  it("shows folded-in detectors as expandable provenance on one canonical finding", async () => {
    const canonical: Finding = {
      ...semanticFinding,
      id: "finding_canonical",
      fingerprint: "def456",
      rule_id: "dangerous-html-sink-without-sanitizer",
      title: "dangerouslySetInnerHTML used without sanitizer",
      confidence: 0.9,
      why_flagged:
        "Rule `dangerous-html-sink-without-sanitizer` matched at src/Bio.tsx:3. Contributing detectors folded into this finding: no-dangerously-set-inner-html.",
      why_not_ignored: "Not ignored because confidence check passed (0.90 >= 0.55).",
      metadata: {
        overlap_group: "react-dangerous-html",
        suppressed_overlap_rules: ["no-dangerously-set-inner-html"],
      },
    };
    render(<ReportFindingDetailCard findings={[canonical]} onOpenPrompt={vi.fn()} />);

    expect(screen.getByText(/Why this was reported/i)).toBeInTheDocument();
    expect(screen.getByText("folded in: no-dangerously-set-inner-html")).toBeInTheDocument();
    expect(screen.getByText("Confidence: 90%")).toBeInTheDocument();
    // Detail copy stays collapsed until the user expands it.
    expect(screen.queryByText(/matched at src\/Bio\.tsx:3/i)).not.toBeInTheDocument();

    await userEvent.click(screen.getByText(/Why this was reported/i));
    expect(screen.getByText(/matched at src\/Bio\.tsx:3/i)).toBeInTheDocument();
    expect(screen.getByText(/Not ignored because/i)).toBeInTheDocument();
  });

  it("omits the provenance section when a finding has no contributors or reasons", () => {
    const plain: Finding = {
      ...semanticFinding,
      id: "finding_plain",
      fingerprint: "ghi789",
      why_flagged: undefined,
      why_not_ignored: undefined,
      metadata: {},
    };
    render(<ReportFindingDetailCard findings={[plain]} onOpenPrompt={vi.fn()} />);

    expect(screen.queryByText(/Why this was reported/i)).not.toBeInTheDocument();
  });
});
