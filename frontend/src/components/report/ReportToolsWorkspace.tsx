import type { ProjectContextDebug, ScanReport } from "@/types/api";
import { ProjectIntelligenceMapPanel } from "./ProjectIntelligenceMapPanel";
import { AiAnalysisPanel } from "./AiAnalysisPanel";
import { AnalyzerDiagnosticsPanel } from "./AnalyzerDiagnosticsPanel";
import { ReportArchitecturePanel } from "./ReportArchitecturePanel";
import { ReportTrendChart } from "./ReportTrendChart";
import { ReportCategoryBreakdown } from "./ReportCategoryBreakdown";
import { IncrementalScanPanel } from "./IncrementalScanPanel";
import { RuntimeContractPanel } from "./RuntimeContractPanel";
import { PRGatePanel } from "./PRGatePanel";
import { SarifExportPanel } from "./SarifExportPanel";
import { BaselineComparePanel } from "./BaselineComparePanel";
import { SuppressionManager } from "./SuppressionManager";

interface ReportToolsWorkspaceProps {
  jobId: string;
  report: ScanReport;
  projectContextDebug?: ProjectContextDebug;
}

export function ReportToolsWorkspace({
  jobId,
  report,
  projectContextDebug,
}: ReportToolsWorkspaceProps) {
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-12">
          <ProjectIntelligenceMapPanel jobId={jobId} />
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="lg:col-span-2">
          <AiAnalysisPanel jobId={jobId} />
        </div>
        <div className="lg:col-span-2">
          <AnalyzerDiagnosticsPanel
            analysisDebug={report.analysis_debug}
            durationMs={report.duration_ms}
          />
        </div>
        <div className="lg:col-span-2 grid grid-cols-1 xl:grid-cols-[minmax(0,1.1fr)_minmax(22rem,0.9fr)] gap-6">
          <ReportArchitecturePanel projectContext={projectContextDebug} />
          <div className="space-y-6">
            <ReportTrendChart jobId={jobId} />
            <ReportCategoryBreakdown findings={report.findings} />
          </div>
        </div>
        <IncrementalScanPanel
          jobId={jobId}
          projectPath={report?.project_path ?? ""}
        />
        <RuntimeContractPanel jobId={jobId} summary={report.runtime_contracts ?? null} />
        <PRGatePanel jobId={jobId} />
        <SarifExportPanel jobId={jobId} />
        <BaselineComparePanel jobId={jobId} />
        <SuppressionManager jobId={jobId} />
      </div>
    </div>
  );
}
