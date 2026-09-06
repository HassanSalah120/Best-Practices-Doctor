import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { cn } from "@/lib/utils";
import { ApiClient, type FindingDispositionStatus, type RemediationRun, type RemediationTask } from "@/lib/api";
import { ChevronDown, ChevronRight, Copy, Loader2, Save } from "lucide-react";

interface RemediationTaskCardProps {
  task: RemediationTask;
  runId: string;
  runDispositions: Record<string, { status: FindingDispositionStatus }>;
  onRunUpdated: (run: RemediationRun) => void;
}

function riskClass(risk: string): string {
  if (risk === "low") return "border-emerald-400/30 bg-emerald-400/10 text-emerald-100";
  if (risk === "high") return "border-red-400/30 bg-red-400/10 text-red-100";
  return "border-amber-400/30 bg-amber-400/10 text-amber-100";
}

const dispositionOptions: Array<{ value: FindingDispositionStatus; label: string }> = [
  { value: "pending", label: "Choose disposition" },
  { value: "fixed", label: "Fixed" },
  { value: "confirmed_false_positive", label: "Confirmed false positive" },
  { value: "intentional_deviation", label: "Intentional deviation" },
  { value: "deferred_with_ticket", label: "Deferred with ticket" },
  { value: "stale_or_not_reproduced", label: "Stale / not reproduced" },
  { value: "blocked", label: "Blocked" },
];

export function RemediationTaskCard({ task, runId, runDispositions, onRunUpdated }: RemediationTaskCardProps) {
  const [expanded, setExpanded] = useState(false);
  const [agentNotes, setAgentNotes] = useState("");
  const [filesChanged, setFilesChanged] = useState(task.affected_files.join("\n"));
  const [ticket, setTicket] = useState("");
  const [dispositions, setDispositions] = useState<Record<string, FindingDispositionStatus>>(
    Object.fromEntries(task.findings.map((finding) => [finding.fingerprint, "pending"])),
  );
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const top = task.fix_rankings[0];
  const commands = task.verification_commands.join("\n");
  const canSubmit = Boolean(agentNotes.trim()) && task.findings.every(
    (finding) => dispositions[finding.fingerprint] && dispositions[finding.fingerprint] !== "pending",
  );

  useEffect(() => {
    setDispositions(
      Object.fromEntries(
        task.findings.map((finding) => [
          finding.fingerprint,
          runDispositions[finding.fingerprint]?.status ?? "pending",
        ]),
      ),
    );
  }, [runDispositions, task.findings]);

  const recordEvidence = async () => {
    if (!canSubmit) {
      setError("Add evidence and choose a disposition for every fingerprint.");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const result = await ApiClient.recordRemediationEvidence(runId, task.task_id, {
        agent_notes: agentNotes.trim(),
        files_changed: filesChanged.split(/\r?\n|,/).map((value) => value.trim()).filter(Boolean),
        strategy_applied: task.chosen_strategy,
        dispositions: task.findings.map((finding) => ({
          fingerprint: finding.fingerprint,
          status: dispositions[finding.fingerprint],
          evidence: agentNotes.trim(),
          ticket: ticket.trim(),
        })),
      });
      onRunUpdated(result.run);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to record remediation evidence");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card className="border-white/10 bg-white/[0.035]">
      <CardHeader className="pb-3">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <CardTitle className="truncate text-sm">{task.group_key}</CardTitle>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <Badge variant="outline" className={cn("text-xs", riskClass(top?.risk_level ?? "medium"))}>
                {task.chosen_strategy}
              </Badge>
              <Badge variant="outline" className="border-white/10 bg-white/5 text-xs">
                {task.state}
              </Badge>
              <span className="text-xs text-muted-foreground">{task.findings.length} finding(s)</span>
            </div>
          </div>
          <Button variant="ghost" size="sm" onClick={() => setExpanded((v) => !v)} className="h-8 px-2">
            {expanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-sm text-slate-300">{top?.rationale ?? "Review the selected findings and apply the safest valid fix."}</p>
        <div className="flex flex-wrap gap-2">
          {task.affected_files.map((file) => (
            <Badge key={file} variant="outline" className="max-w-full truncate border-cyan-400/20 bg-cyan-400/10 text-xs text-cyan-100">
              {file}
            </Badge>
          ))}
        </div>

        {expanded ? (
          <div className="space-y-4">
            <div>
              <div className="mb-2 text-xs font-semibold uppercase text-muted-foreground">Findings</div>
              <div className="space-y-2">
                {task.findings.map((finding) => (
                  <div key={finding.fingerprint} className="rounded-md border border-white/10 bg-slate-950/40 p-2 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline" className="border-white/10 text-[10px]">{finding.severity}</Badge>
                      <span className="font-mono text-slate-200">{finding.rule_id}</span>
                      <span className="text-muted-foreground">{finding.file_path}:{finding.line ?? 1}</span>
                    </div>
                    <p className="mt-2 text-slate-300">{finding.fix_suggestion}</p>
                    {finding.false_positive_notes ? (
                      <p className="mt-2 italic text-amber-100/80">{finding.false_positive_notes}</p>
                    ) : null}
                  </div>
                ))}
              </div>
            </div>

            <div>
              <div className="mb-2 text-xs font-semibold uppercase text-muted-foreground">Acceptance Checks</div>
              <div className="space-y-1">
                {(top?.acceptance_checks ?? []).map((check) => (
                  <label key={check} className="flex items-start gap-2 text-xs text-slate-300">
                    <input type="checkbox" className="mt-0.5" />
                    <span>{check}</span>
                  </label>
                ))}
              </div>
            </div>

            <div>
              <div className="mb-2 flex items-center justify-between">
                <div className="text-xs font-semibold uppercase text-muted-foreground">Verification Commands</div>
                <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={() => void navigator.clipboard?.writeText(commands)}>
                  <Copy className="mr-1 h-3 w-3" />
                  Copy
                </Button>
              </div>
              <pre className="max-h-36 overflow-auto rounded-md bg-slate-950/70 p-3 text-xs text-slate-200">{commands}</pre>
            </div>

            <div className="space-y-2 rounded-md border border-cyan-400/20 bg-cyan-400/5 p-3">
              <div className="text-xs font-semibold uppercase text-cyan-100">Evidence &amp; dispositions</div>
              <textarea
                value={agentNotes}
                onChange={(event) => setAgentNotes(event.target.value)}
                placeholder="Record what changed, why it is safe, and the evidence supporting each disposition."
                className="min-h-20 w-full rounded-md border border-white/10 bg-slate-950/70 p-2 text-xs text-white outline-none"
              />
              <input
                value={filesChanged}
                onChange={(event) => setFilesChanged(event.target.value)}
                placeholder="Changed files, one per line"
                className="h-9 w-full rounded-md border border-white/10 bg-slate-950/70 px-2 text-xs text-white outline-none"
              />
              <input
                value={ticket}
                onChange={(event) => setTicket(event.target.value)}
                placeholder="Ticket/reference (required for deferred findings)"
                className="h-9 w-full rounded-md border border-white/10 bg-slate-950/70 px-2 text-xs text-white outline-none"
              />
              <div className="space-y-2">
                {task.findings.map((finding) => (
                  <label key={finding.fingerprint} className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="min-w-0 flex-1 truncate font-mono text-slate-300">{finding.fingerprint}</span>
                    <select
                      value={dispositions[finding.fingerprint] ?? "pending"}
                      onChange={(event) => setDispositions((current) => ({
                        ...current,
                        [finding.fingerprint]: event.target.value,
                      }))}
                      className="h-8 max-w-full rounded-md border border-white/10 bg-slate-950 px-2 text-xs text-white"
                    >
                      {dispositionOptions.map((option) => (
                        <option key={option.value} value={option.value}>{option.label}</option>
                      ))}
                    </select>
                  </label>
                ))}
              </div>
              {error ? <div className="rounded-md border border-red-400/20 bg-red-400/10 p-2 text-xs text-red-100">{error}</div> : null}
              <Button size="sm" onClick={() => void recordEvidence()} disabled={saving || !canSubmit}>
                {saving ? <Loader2 className="mr-2 h-3 w-3 animate-spin" /> : <Save className="mr-2 h-3 w-3" />}
                Record evidence
              </Button>
            </div>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
