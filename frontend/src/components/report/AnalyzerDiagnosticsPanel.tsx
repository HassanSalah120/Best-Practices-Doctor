import { AlertTriangle, CheckCircle2, Database, Gauge, ShieldCheck, Timer, Wrench } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { AnalysisDebug } from "@/types/api";

type AnalyzerDiagnosticsPanelProps = {
  analysisDebug?: AnalysisDebug;
  durationMs?: number;
};

function record(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
}

function numeric(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

function formatDuration(value: number): string {
  if (value < 1_000) return `${Math.round(value)} ms`;
  return `${(value / 1_000).toFixed(value < 10_000 ? 2 : 1)} s`;
}

function sumNumericRecord(value: Record<string, number> | undefined): number {
  return Object.values(value ?? {}).reduce((total, entry) => total + numeric(entry), 0);
}

export function AnalyzerDiagnosticsPanel({ analysisDebug, durationMs = 0 }: AnalyzerDiagnosticsPanelProps) {
  const performance = analysisDebug?.analysis_performance;
  const facts = record(performance?.facts);
  const rules = performance?.rules ?? {};
  const sourceStore = rules.source_store ?? {};
  const pipeline = analysisDebug?.pipeline_stages;
  const pipelineCache = analysisDebug?.pipeline_cache;
  const stageTimings = Object.entries(pipeline?.timings_ms ?? {}).sort((a, b) => b[1] - a[1]);
  const slowestRules = (rules.slowest_rules ?? []).slice(0, 8);
  const ruleErrorSamples = (rules.file_error_samples ?? []).slice(0, 10).map((sample) => ({
    phase: String(sample.phase ?? "rule"),
    ruleId: String(sample.rule_id ?? "unknown-rule"),
    file: String(sample.file ?? "unknown-file"),
    error: String(sample.error ?? "Unknown evaluation error"),
  }));
  const parseErrorSamples = Array.isArray(facts.parse_error_samples)
    ? facts.parse_error_samples.slice(0, 10).map((value) => {
        const sample = record(value);
        return {
          language: String(sample.language ?? "source"),
          file: String(sample.file ?? "unknown-file"),
          error: String(sample.error ?? "Unknown parser error"),
        };
      })
    : [];
  const processingErrorSamples = Array.isArray(facts.processing_error_samples)
    ? facts.processing_error_samples.slice(0, 10).map((value) => String(value))
    : [];

  const ruleExecutions = Array.isArray(analysisDebug?.rule_execution) ? analysisDebug.rule_execution : [];
  const abstainedRules = ruleExecutions.filter(
    (item) => item.abstained === true || item.status === "abstained",
  );

  const filesSelected = numeric(facts.files_selected);
  const filesProcessed = numeric(facts.files_processed);
  const filesTruncated = numeric(facts.files_truncated);
  const filesOverSizeLimit = numeric(facts.files_over_size_limit) + numeric(sourceStore.files_over_size_limit);
  const parseErrors = numeric(facts.parse_errors);
  const processingErrors = numeric(facts.processing_errors);
  const ruleFileErrors =
    numeric(rules.regex_file_errors) +
    numeric(rules.ast_file_errors) +
    numeric(rules.call_once_rule_errors) +
    numeric(rules.rule_load_errors) +
    numeric(rules.rule_setup_errors);
  const rulesWithErrors = rules.rules_with_errors ?? [];
  const sourceFailures = numeric(sourceStore.read_failures);
  const warnings = pipeline?.warnings ?? [];
  const inventoryLimited = facts.inventory_limit_reached === true || pipelineCache?.manifest?.inventory_limit_reached === true;
  const pipelineCacheHits = sumNumericRecord(pipelineCache?.hits);
  const pipelineCacheMisses = sumNumericRecord(pipelineCache?.misses);
  const hasDegradedCoverage =
    inventoryLimited || filesTruncated > 0 || parseErrors > 0 || processingErrors > 0 || ruleFileErrors > 0 || sourceFailures > 0;

  if (!performance && !pipeline) {
    return (
      <Card className="border-white/10 bg-slate-950/45">
        <CardHeader>
          <CardTitle>Analyzer diagnostics</CardTitle>
          <CardDescription>This report was created before detailed scanner telemetry was available.</CardDescription>
        </CardHeader>
      </Card>
    );
  }

  return (
    <Card className="overflow-hidden border-white/10 bg-slate-950/45">
      <CardHeader className="border-b border-white/10">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Gauge className="h-5 w-5 text-cyan-300" />
              Analyzer diagnostics
            </CardTitle>
            <CardDescription className="mt-2">
              Scanner coverage, parser health, source caching, and slow-rule telemetry for this report.
            </CardDescription>
          </div>
          <Badge variant={hasDegradedCoverage ? "destructive" : "secondary"}>
            {hasDegradedCoverage ? "Review coverage warnings" : "Analysis completed cleanly"}
          </Badge>
        </div>
      </CardHeader>

      <CardContent className="space-y-5 pt-6">
        {hasDegradedCoverage || warnings.length > 0 ? (
          <div className="rounded-xl border border-amber-400/20 bg-amber-400/10 p-4 text-sm text-amber-50">
            <div className="flex items-center gap-2 font-semibold">
              <AlertTriangle className="h-4 w-4" />
              Analysis coverage needs attention
            </div>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-amber-50/80">
              {inventoryLimited ? <li>The repository inventory reached its safety limit.</li> : null}
              {filesTruncated > 0 ? <li>{filesTruncated} eligible files were sampled out by the configured file cap.</li> : null}
              {parseErrors > 0 ? <li>{parseErrors} files contained parser errors or parser failures.</li> : null}
              {processingErrors > 0 ? <li>{processingErrors} files failed during fact extraction.</li> : null}
              {ruleFileErrors > 0 ? (
                <li>
                  {ruleFileErrors} rule evaluation(s) failed across {rulesWithErrors.length || "unknown"} rule(s); unaffected analysis continued.
                </li>
              ) : null}
              {sourceFailures > 0 ? <li>{sourceFailures} inventoried source files could not be read.</li> : null}
              {warnings.map((warning, index) => <li key={`${warning}-${index}`}>{warning}</li>)}
            </ul>
          </div>
        ) : (
          <div className="flex items-center gap-2 rounded-xl border border-emerald-400/20 bg-emerald-400/10 p-4 text-sm text-emerald-100">
            <CheckCircle2 className="h-4 w-4" />
            No scanner truncation, parser failures, source read failures, or pipeline warnings were reported.
          </div>
        )}

        {ruleErrorSamples.length > 0 ? (
          <div className="rounded-xl border border-red-400/20 bg-red-500/[0.07] p-4 text-sm text-red-50">
            <div className="font-semibold">Rule evaluation failure samples</div>
            <p className="mt-1 text-xs text-red-100/65">
              These evaluations were skipped. Use the rule, file, and error below to reproduce the analyzer defect.
            </p>
            <ul className="mt-3 space-y-2">
              {ruleErrorSamples.map((sample, index) => (
                <li key={`${sample.phase}-${sample.ruleId}-${sample.file}-${index}`} className="rounded-lg bg-black/20 p-2">
                  <div className="font-mono text-xs text-red-100">
                    {sample.phase} / {sample.ruleId} / {sample.file}
                  </div>
                  <div className="mt-1 break-words text-xs text-red-100/70">{sample.error}</div>
                </li>
              ))}
            </ul>
            {ruleFileErrors > ruleErrorSamples.length ? (
              <p className="mt-2 text-xs text-red-100/60">
                Showing {ruleErrorSamples.length} of {ruleFileErrors} failed evaluations.
              </p>
            ) : null}
          </div>
        ) : null}

        {parseErrorSamples.length > 0 || processingErrorSamples.length > 0 ? (
          <div className="rounded-xl border border-amber-400/20 bg-amber-500/[0.07] p-4 text-sm text-amber-50">
            <div className="font-semibold">Parser and extraction failure samples</div>
            <p className="mt-1 text-xs text-amber-100/65">
              These files used fallback extraction or could not be fully analyzed.
            </p>
            <ul className="mt-3 space-y-2">
              {parseErrorSamples.map((sample, index) => (
                <li key={`${sample.language}-${sample.file}-${index}`} className="rounded-lg bg-black/20 p-2">
                  <div className="font-mono text-xs text-amber-100">{sample.language} / {sample.file}</div>
                  <div className="mt-1 break-words text-xs text-amber-100/70">{sample.error}</div>
                </li>
              ))}
              {processingErrorSamples.map((sample, index) => (
                <li key={`${sample}-${index}`} className="rounded-lg bg-black/20 p-2 text-xs text-amber-100/70">
                  {sample}
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        {abstainedRules.length > 0 ? (
          <div className="rounded-xl border border-sky-400/20 bg-sky-500/[0.07] p-4 text-sm text-sky-50">
            <div className="flex items-center justify-between">
              <div className="font-semibold flex items-center gap-2 text-sky-200">
                <ShieldCheck className="h-4 w-4 text-sky-300" />
                Abstained rules ({abstainedRules.length})
              </div>
              <Badge variant="outline" className="border-sky-400/30 text-sky-200 text-xs">
                Safely abstained
              </Badge>
            </div>
            <p className="mt-1 text-xs text-sky-100/70">
              These rules verified that their required preconditions or evidence were absent/unmet, and abstained cleanly to prevent false positives.
            </p>
            <ul className="mt-3 space-y-2">
              {abstainedRules.map((rule) => (
                <li key={rule.id} className="rounded-lg bg-black/20 p-2.5">
                  <div className="font-mono text-xs text-sky-200 font-medium">{rule.id}</div>
                  {rule.abstention_reason ? (
                    <div className="mt-1 text-xs text-sky-100/75">{rule.abstention_reason}</div>
                  ) : null}
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <Metric
            label="Files processed"
            value={`${filesProcessed}/${filesSelected || filesProcessed}`}
            detail={`${numeric(facts.files_ignored)} ignored`}
          />
          <Metric
            label="Total duration"
            value={formatDuration(durationMs)}
            detail={`${numeric(facts.scan_workers)} scan workers`}
          />
          <Metric
            label="Source cache"
            value={`${numeric(sourceStore.cache_hits)} hits`}
            detail={`${numeric(sourceStore.disk_reads)} disk reads`}
          />
          <Metric
            label="Rule workload"
            value={`${numeric(rules.regex_rule_file_pairs) + numeric(rules.ast_rule_file_pairs)} pairs`}
            detail={`${numeric(rules.deduped_exact_findings)} exact duplicates removed`}
          />
        </div>

        <div className="grid gap-4 xl:grid-cols-2">
          <section className="rounded-xl border border-white/10 bg-white/[0.035] p-4">
            <h4 className="flex items-center gap-2 text-sm font-semibold text-white">
              <Timer className="h-4 w-4 text-cyan-300" />
              Pipeline stages
            </h4>
            <div className="mt-3 space-y-2">
              {stageTimings.length > 0 ? stageTimings.map(([stage, timing]) => (
                <div key={stage} className="flex items-center justify-between gap-4 text-sm">
                  <span className="text-white/65">{stage.replace(/_/g, " ")}</span>
                  <span className="font-mono text-white/85">{formatDuration(timing)}</span>
                </div>
              )) : <p className="text-sm text-white/45">Stage timings are unavailable.</p>}
            </div>
          </section>

          <section className="rounded-xl border border-white/10 bg-white/[0.035] p-4">
            <h4 className="flex items-center gap-2 text-sm font-semibold text-white">
              <Wrench className="h-4 w-4 text-violet-300" />
              Slowest rules
            </h4>
            <div className="mt-3 space-y-2">
              {slowestRules.length > 0 ? slowestRules.map((rule) => (
                <div key={rule.rule_id} className="flex items-center justify-between gap-4 text-sm">
                  <span className="min-w-0 truncate text-white/65">{rule.rule_id}</span>
                  <span className="shrink-0 font-mono text-white/85">{formatDuration(rule.execution_time_ms)}</span>
                </div>
              )) : <p className="text-sm text-white/45">Slow-rule telemetry is unavailable.</p>}
            </div>
          </section>
        </div>

        <div className="flex flex-wrap gap-2 text-xs text-white/50">
          <span className="inline-flex items-center gap-1 rounded-full border border-white/10 px-2.5 py-1">
            <Database className="h-3.5 w-3.5" /> {numeric(sourceStore.bytes_read).toLocaleString()} source bytes read
          </span>
          <span className="rounded-full border border-white/10 px-2.5 py-1">{filesOverSizeLimit} files over size limit</span>
          <span className="rounded-full border border-white/10 px-2.5 py-1">{numeric(facts.php_regex_fallback_files)} PHP fallbacks</span>
          <span className="rounded-full border border-white/10 px-2.5 py-1">{numeric(facts.js_regex_fallback_files)} JS fallbacks</span>
          <span className="rounded-full border border-white/10 px-2.5 py-1">
            {pipelineCacheHits} pipeline cache hits / {pipelineCacheMisses} misses
          </span>
          <span className="rounded-full border border-white/10 px-2.5 py-1">
            {numeric(pipelineCache?.manifest?.files_hashed)} manifest files hashed
          </span>
        </div>
      </CardContent>
    </Card>
  );
}

function Metric({ label, value, detail }: { label: string; value: string; detail: string }) {
  return (
    <div className="rounded-xl border border-white/10 bg-white/[0.035] p-4">
      <div className="text-xs font-semibold uppercase tracking-[0.16em] text-white/40">{label}</div>
      <div className="mt-2 text-2xl font-bold text-white">{value}</div>
      <div className="mt-1 text-xs text-white/45">{detail}</div>
    </div>
  );
}
