import { FileText, Sparkles } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { ScanReport } from "@/types/api";
import { AutoFixPanel } from "./AutoFixPanel";
import { RemediationRunsPanel } from "./RemediationRunsPanel";

interface ReportFixWorkspaceProps {
  jobId: string;
  report: ScanReport | null;
  selectedFindingFingerprints: Set<string>;
  selectedFilePath: string | null;
  actionPlanLength: number;
  groupedFindingsLength: number;
  openProjectPrompt: () => void;
  openFilePrompt: () => void;
}

export function ReportFixWorkspace({
  jobId,
  report,
  selectedFindingFingerprints,
  selectedFilePath,
  actionPlanLength,
  groupedFindingsLength,
  openProjectPrompt,
  openFilePrompt,
}: ReportFixWorkspaceProps) {
  return (
    <div className="space-y-6">
      <RemediationRunsPanel
        jobId={jobId}
        selectedFingerprints={Array.from(selectedFindingFingerprints)}
      />
      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1.25fr)_minmax(22rem,0.75fr)] gap-6">
        <AutoFixPanel
          jobId={jobId}
          projectPath={report?.project_path ?? ""}
          selectedFile={selectedFilePath}
        />
        <Card className="border-white/10 bg-white/[0.035]">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-muted-foreground" />
              Briefs for manual fixes
            </CardTitle>
            <CardDescription>
              Auto-Fix only writes safe fixes. Use briefs for risky/refactor work that needs judgment.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <Button
              variant="premium"
              className="w-full justify-start"
              onClick={openProjectPrompt}
              disabled={actionPlanLength === 0}
            >
              <Sparkles className="mr-2 h-4 w-4" />
              Create project brief
            </Button>
            <Button
              variant="outline"
              className="w-full justify-start border-white/10 bg-white/5"
              onClick={openFilePrompt}
              disabled={!selectedFilePath || groupedFindingsLength === 0}
            >
              <FileText className="mr-2 h-4 w-4" />
              Create selected-file brief
            </Button>
            <div className="rounded-xl border border-white/10 bg-slate-950/45 p-3 text-sm text-white/60">
              Select a file or finding from Triage/Files to scope Auto-Fix and briefs.
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
