import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  Loader2,
  RefreshCw,
  ShieldAlert,
  Sparkles,
} from "lucide-react";

import {
  ApiClient,
  type AiAnalysisResponse,
  type AiFindingDecision,
  type AiProviderStatus,
} from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { cn } from "@/lib/utils";

interface AiAnalysisPanelProps {
  jobId: string;
}

type VerdictFilter = "all" | AiFindingDecision["verdict"] | "not_assessed";

const DEFAULT_GOAL =
  "Audit every included finding against the supplied evidence, prioritize confirmed work, and identify likely false positives without relying on paths or naming conventions alone.";

const verdictCopy: Record<AiFindingDecision["verdict"], { label: string; className: string }> = {
  fix: { label: "Fix", className: "border-red-400/30 bg-red-500/15 text-red-100" },
  verify: { label: "Verify", className: "border-amber-400/30 bg-amber-500/15 text-amber-100" },
  likely_false_positive: {
    label: "Likely false positive",
    className: "border-cyan-400/30 bg-cyan-500/15 text-cyan-100",
  },
  defer: { label: "Defer", className: "border-slate-400/30 bg-slate-500/15 text-slate-200" },
};

function countVerdicts(result: AiAnalysisResponse): Record<VerdictFilter, number> {
  const counts: Record<VerdictFilter, number> = {
    all: result.decisions.length,
    fix: 0,
    verify: 0,
    likely_false_positive: 0,
    defer: 0,
    not_assessed: 0,
  };
  for (const decision of result.decisions) {
    counts[decision.verdict] += 1;
    if (decision.origin === "not_assessed") counts.not_assessed += 1;
  }
  return counts;
}

export function AiAnalysisPanel({ jobId }: AiAnalysisPanelProps) {
  const [status, setStatus] = useState<AiProviderStatus | null>(null);
  const [statusLoading, setStatusLoading] = useState(true);
  const [goal, setGoal] = useState(DEFAULT_GOAL);
  const [model, setModel] = useState("big-pickle");
  const [includeSource, setIncludeSource] = useState(true);
  const [consent, setConsent] = useState(false);
  const [detectFalsePositives, setDetectFalsePositives] = useState(true);
  const [maxFindings, setMaxFindings] = useState(200);
  const [running, setRunning] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [modelVerification, setModelVerification] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AiAnalysisResponse | null>(null);
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>("all");
  const [showAllDecisions, setShowAllDecisions] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setStatusLoading(true);
    Promise.allSettled([ApiClient.getAiStatus(), ApiClient.getLatestAiAnalysis(jobId)])
      .then(([statusResult, analysisResult]) => {
        if (cancelled) return;
        if (statusResult.status === "fulfilled") {
          setStatus(statusResult.value);
          setModel(statusResult.value.model);
        } else {
          setError(statusResult.reason instanceof Error ? statusResult.reason.message : "AI status is unavailable.");
        }
        if (analysisResult.status === "fulfilled") setResult(analysisResult.value);
      })
      .finally(() => {
        if (!cancelled) setStatusLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [jobId]);

  const verdictCounts = useMemo(() => (result ? countVerdicts(result) : null), [result]);
  const visibleDecisions = useMemo(() => {
    if (!result) return [];
    if (verdictFilter === "all") return result.decisions;
    if (verdictFilter === "not_assessed") {
      return result.decisions.filter((decision) => decision.origin === "not_assessed");
    }
    return result.decisions.filter((decision) => decision.verdict === verdictFilter);
  }, [result, verdictFilter]);
  const renderedDecisions = showAllDecisions ? visibleDecisions : visibleDecisions.slice(0, 50);

  const runAnalysis = async (force: boolean) => {
    setRunning(true);
    setError(null);
    try {
      const response = await ApiClient.runAiAnalysis(jobId, {
        goal: goal.trim() || DEFAULT_GOAL,
        detect_false_positives: detectFalsePositives,
        include_source: includeSource,
        external_data_acknowledged: consent,
        source_upload_acknowledged: includeSource ? consent : false,
        model,
        max_findings: maxFindings,
        force,
      });
      setResult(response);
      setVerdictFilter("all");
      setShowAllDecisions(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "AI analysis failed.");
    } finally {
      setRunning(false);
    }
  };

  const verifyModel = async () => {
    setVerifying(true);
    setError(null);
    setModelVerification(null);
    try {
      const response = await ApiClient.getAiModels();
      const available = response.models.some((item) => item.id === model);
      setModelVerification(
        available
          ? `${model} is currently available from OpenCode.`
          : `${model} was not returned by OpenCode's current model catalogue.`,
      );
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not verify the configured model.");
    } finally {
      setVerifying(false);
    }
  };

  const runDisabled =
    running || statusLoading || !status?.configured || !goal.trim() || !consent;

  return (
    <Card className="overflow-hidden border-cyan-400/20 bg-gradient-to-br from-cyan-500/[0.08] via-slate-950/75 to-blue-500/[0.06]">
      <CardHeader className="gap-3 border-b border-white/10">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Sparkles className="h-5 w-5 text-cyan-300" />
              Evidence-grounded AI audit
            </CardTitle>
            <CardDescription className="mt-2 max-w-3xl">
              Big Pickle reviews exact finding fingerprints in bounded batches. Model conclusions stay separate from
              findings it did not assess, and the report shows its complete coverage.
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Badge
              variant="outline"
              className={cn(
                status?.configured
                  ? "border-emerald-400/30 bg-emerald-500/10 text-emerald-200"
                  : "border-amber-400/30 bg-amber-500/10 text-amber-100",
              )}
            >
              {statusLoading ? "Checking configuration" : status?.configured ? "Configured" : "Not configured"}
            </Badge>
            <Badge variant="outline" className="border-cyan-400/20 text-cyan-100">
              {status?.model ?? model}
            </Badge>
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-5 pt-6">
        {status && !status.configured ? (
          <div className="rounded-xl border border-amber-400/25 bg-amber-500/10 p-4 text-sm text-amber-50">
            <div className="flex items-start gap-3">
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" />
              <div>
                <div className="font-semibold">OpenCode is not ready</div>
                <div className="mt-1 text-amber-100/80">{status.configuration_error}</div>
                <div className="mt-2 text-xs text-amber-100/65">
                  Set BPD_OPENCODE_API_KEY before starting the backend. BPD_OPENCODE_URL defaults to the official
                  OpenCode Zen API.
                </div>
              </div>
            </div>
          </div>
        ) : null}

        <div className="rounded-xl border border-fuchsia-400/20 bg-fuchsia-500/[0.08] p-4">
          <div className="flex items-start gap-3">
            <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-fuchsia-300" />
            <div className="text-sm">
              <div className="font-semibold text-fuchsia-100">External model privacy</div>
              <p className="mt-1 text-fuchsia-100/75">
                {status?.privacy_notice ??
                  "Big Pickle may use data collected during its free period to improve the model. Source upload requires explicit consent."}
              </p>
              <p className="mt-2 text-xs text-fuchsia-100/60">
                BPD blocks common secret files and redacts common credential patterns, but automated redaction cannot
                guarantee that every confidential value is removed.
              </p>
            </div>
          </div>
        </div>

        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_18rem]">
          <label className="space-y-2 text-sm text-white/80">
            <span className="font-medium text-white">Audit goal</span>
            <textarea
              value={goal}
              onChange={(event) => setGoal(event.target.value)}
              rows={5}
              maxLength={4_000}
              className="w-full resize-y rounded-xl border border-white/10 bg-slate-950/70 px-3 py-2 text-sm text-white outline-none ring-offset-background placeholder:text-white/35 focus:ring-2 focus:ring-cyan-400/50"
            />
          </label>

          <div className="space-y-3 rounded-xl border border-white/10 bg-black/15 p-4 text-sm">
            <label className="block space-y-1.5">
              <span className="text-xs font-medium uppercase tracking-wide text-white/50">Model</span>
              <select
                value={model}
                onChange={(event) => setModel(event.target.value)}
                className="h-10 w-full rounded-lg border border-white/10 bg-slate-950 px-3 text-white"
              >
                {(status?.allowed_models.length ? status.allowed_models : [model]).map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>
            </label>
            <Button type="button" size="sm" variant="outline" disabled={verifying || !status?.configured} onClick={verifyModel}>
              {verifying ? <Loader2 className="mr-2 h-3.5 w-3.5 animate-spin" /> : <CheckCircle2 className="mr-2 h-3.5 w-3.5" />}
              Verify availability
            </Button>
            {modelVerification ? <div className="text-xs text-cyan-100/75">{modelVerification}</div> : null}
            <label className="block space-y-1.5">
              <span className="text-xs font-medium uppercase tracking-wide text-white/50">Finding limit</span>
              <input
                type="number"
                min={1}
                max={500}
                value={maxFindings}
                onChange={(event) => setMaxFindings(Math.max(1, Math.min(500, Number(event.target.value) || 1)))}
                className="h-10 w-full rounded-lg border border-white/10 bg-slate-950 px-3 text-white"
              />
            </label>
          </div>
        </div>

        <div className="grid gap-3 lg:grid-cols-3">
          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-white/10 bg-white/[0.035] p-3 text-sm">
            <input
              type="checkbox"
              checked={includeSource}
              onChange={(event) => setIncludeSource(event.target.checked)}
              className="mt-1"
            />
            <span>
              <span className="flex items-center gap-2 font-medium text-white">
                {includeSource ? <Eye className="h-4 w-4 text-cyan-300" /> : <EyeOff className="h-4 w-4" />}
                Include redacted source
              </span>
              <span className="mt-1 block text-xs text-white/50">Improves verdict quality with line-local evidence.</span>
            </span>
          </label>

          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-white/10 bg-white/[0.035] p-3 text-sm">
            <input
              type="checkbox"
              checked={detectFalsePositives}
              onChange={(event) => setDetectFalsePositives(event.target.checked)}
              className="mt-1"
            />
            <span>
              <span className="font-medium text-white">Audit false positives</span>
              <span className="mt-1 block text-xs text-white/50">Requires positive contradictory evidence, not missing context.</span>
            </span>
          </label>

          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-fuchsia-400/20 bg-fuchsia-500/[0.06] p-3 text-sm">
            <input
              type="checkbox"
              checked={consent}
              onChange={(event) => setConsent(event.target.checked)}
              className="mt-1"
            />
            <span>
              <span className="font-medium text-white">I approve external AI data sharing</span>
              <span className="mt-1 block text-xs text-white/50">
                Shares finding metadata and, when enabled, redacted source. Required each time this page is opened.
              </span>
            </span>
          </label>
        </div>

        {error ? (
          <div className="rounded-xl border border-red-400/25 bg-red-500/10 p-3 text-sm text-red-100">
            {error}
          </div>
        ) : null}

        <div className="flex flex-wrap items-center gap-3">
          <Button type="button" variant="premium" disabled={runDisabled} onClick={() => void runAnalysis(false)}>
            {running ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Sparkles className="mr-2 h-4 w-4" />}
            {running ? "Auditing findings..." : "Run AI audit"}
          </Button>
          {result ? (
            <Button type="button" variant="outline" disabled={runDisabled} onClick={() => void runAnalysis(true)}>
              <RefreshCw className="mr-2 h-4 w-4" />
              Run fresh audit
            </Button>
          ) : null}
          {!consent ? (
            <span className="text-xs text-fuchsia-100/70">Approve external AI data sharing to enable analysis.</span>
          ) : null}
        </div>

        {result ? (
          <div className="space-y-5 border-t border-white/10 pt-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h4 className="font-semibold text-white">Audit result</h4>
                <p className="mt-1 text-xs text-white/50">
                  {result.model} / {result.analysis_quality} / {result.cached ? "cached" : "fresh"} /{" "}
                  {new Date(result.generated_at).toLocaleString()}
                </p>
              </div>
              <Badge
                variant="outline"
                className={cn(
                  result.analysis_quality === "complete"
                    ? "border-emerald-400/30 bg-emerald-500/10 text-emerald-100"
                    : "border-amber-400/30 bg-amber-500/10 text-amber-100",
                )}
              >
                {result.analysis_quality === "complete" ? "Complete coverage" : "Partial coverage"}
              </Badge>
            </div>

            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
              {[
                ["Assessed", `${result.coverage.model_assessed_findings}/${result.coverage.selected_findings}`],
                ["Source files", result.coverage.source_files_included],
                ["Redactions", result.coverage.redactions_applied],
                ["Not assessed", result.coverage.not_assessed_findings],
                ["Omitted", result.coverage.omitted_findings],
              ].map(([label, value]) => (
                <div key={label} className="rounded-xl border border-white/10 bg-black/15 p-3">
                  <div className="text-xs uppercase tracking-wide text-white/40">{label}</div>
                  <div className="mt-1 text-lg font-semibold text-white">{value}</div>
                </div>
              ))}
            </div>

            <div className="rounded-xl border border-white/10 bg-black/15 p-4">
              <div className="text-sm font-semibold text-white">Summary</div>
              <ul className="mt-2 space-y-1.5 text-sm text-white/70">
                {result.summary.map((item) => (
                  <li key={item} className="flex gap-2">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-cyan-300" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>

            {result.warnings.length ? (
              <div className="rounded-xl border border-amber-400/20 bg-amber-500/[0.07] p-4">
                <div className="flex items-center gap-2 text-sm font-semibold text-amber-100">
                  <AlertTriangle className="h-4 w-4" /> Coverage and provider warnings
                </div>
                <ul className="mt-2 space-y-1 text-xs text-amber-100/70">
                  {result.warnings.map((warning) => (
                    <li key={warning}>- {warning}</li>
                  ))}
                </ul>
              </div>
            ) : null}

            {result.patterns.length ? (
              <div>
                <div className="text-sm font-semibold text-white">Cross-finding patterns</div>
                <div className="mt-2 flex flex-wrap gap-2">
                  {result.patterns.map((pattern) => (
                    <Badge key={pattern} variant="outline" className="max-w-full whitespace-normal border-blue-400/20 text-blue-100">
                      {pattern}
                    </Badge>
                  ))}
                </div>
              </div>
            ) : null}

            {verdictCounts ? (
              <div className="flex flex-wrap gap-2">
                {(
                  ["all", "fix", "verify", "likely_false_positive", "defer", "not_assessed"] as VerdictFilter[]
                ).map((filter) => (
                  <button
                    type="button"
                    key={filter}
                    onClick={() => {
                      setVerdictFilter(filter);
                      setShowAllDecisions(false);
                    }}
                    className={cn(
                      "rounded-full border px-3 py-1.5 text-xs transition",
                      verdictFilter === filter
                        ? "border-cyan-300/50 bg-cyan-400/15 text-cyan-50"
                        : "border-white/10 bg-white/[0.03] text-white/60 hover:bg-white/[0.07]",
                    )}
                  >
                    {filter.replaceAll("_", " ")} ({verdictCounts[filter]})
                  </button>
                ))}
              </div>
            ) : null}

            <div className="space-y-3">
              {renderedDecisions.map((decision) => {
                const copy = verdictCopy[decision.verdict];
                return (
                  <details key={decision.fingerprint} className="group rounded-xl border border-white/10 bg-black/15 p-4">
                    <summary className="cursor-pointer list-none">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <Badge variant="outline" className={copy.className}>{copy.label}</Badge>
                            <Badge variant="outline" className="border-white/10 text-white/60">{decision.confidence}</Badge>
                            {decision.origin === "not_assessed" ? (
                              <Badge variant="outline" className="border-amber-400/30 text-amber-100">Not model-assessed</Badge>
                            ) : null}
                          </div>
                          <div className="mt-2 font-medium text-white">{decision.summary}</div>
                          <div className="mt-1 truncate text-xs text-white/45">
                            {decision.rule_id} / {decision.file}{decision.line ? `:${decision.line}` : ""}
                          </div>
                        </div>
                        <span className="text-xs text-white/35 group-open:hidden">Show evidence</span>
                      </div>
                    </summary>
                    <div className="mt-4 grid gap-4 border-t border-white/10 pt-4 lg:grid-cols-2">
                      <div>
                        <div className="text-xs font-semibold uppercase tracking-wide text-white/40">Evidence</div>
                        {decision.evidence.length ? (
                          <ul className="mt-2 space-y-1 text-sm text-white/70">
                            {decision.evidence.map((evidence) => <li key={evidence}>- {evidence}</li>)}
                          </ul>
                        ) : (
                          <p className="mt-2 text-sm text-white/45">No model evidence was returned.</p>
                        )}
                      </div>
                      <div className="space-y-3 text-sm">
                        <div>
                          <div className="text-xs font-semibold uppercase tracking-wide text-white/40">Rationale</div>
                          <p className="mt-1 text-white/70">{decision.rationale}</p>
                        </div>
                        <div>
                          <div className="text-xs font-semibold uppercase tracking-wide text-white/40">Recommended action</div>
                          <p className="mt-1 text-white/70">{decision.recommended_action}</p>
                        </div>
                      </div>
                    </div>
                  </details>
                );
              })}
              {visibleDecisions.length > renderedDecisions.length ? (
                <Button type="button" variant="outline" onClick={() => setShowAllDecisions(true)}>
                  Show all {visibleDecisions.length} decisions
                </Button>
              ) : null}
            </div>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
