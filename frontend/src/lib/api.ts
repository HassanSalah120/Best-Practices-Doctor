import type {
  ScanJob,
  ScanReport,
  Finding,
  ScanProjectContextOverrides,
  ProjectContextSuggestionResponse,
  ProjectMapResponse,
  ProjectExplainerResponse,
  RuntimeContractMode,
  RuntimeContractSummary,
  RuntimeRouteScope,
  GeneratedContractTest,
  RuleV2,
  AnalysisContextDebug,
  AgentRulesPreview,
  AgentRulesWriteResult,
  AgentRulesDryRunResult,
  AgentRulesBaselineResult,
  AddSuppressionRequest,
  SuppressionResult,
  SuppressionListResult,
  ClearExpiredSuppressionsResult,
  ApiErrorPayload,
} from "@/types/api";

export type {
  AddSuppressionRequest,
  SuppressionResult,
  SuppressionListResult,
  ClearExpiredSuppressionsResult,
  ApiErrorPayload,
};
import { isTauriRuntime } from "@/lib/tauri";

const CONFIGURED_API_BASE = import.meta.env.VITE_BPDOCTOR_API_BASE_URL;
const BROWSER_API_CANDIDATES = [
  CONFIGURED_API_BASE,
  "http://127.0.0.1:8000/api",
  "http://localhost:8000/api",
  "http://127.0.0.1:50501/api",
  "http://localhost:50501/api",
  "http://127.0.0.1:50401/api",
  "http://localhost:50401/api",
].filter((candidate, index, values): candidate is string => Boolean(candidate) && values.indexOf(candidate) === index);

let API_BASE = CONFIGURED_API_BASE || "http://127.0.0.1:8000/api";
let SECURITY_TOKEN = "";
let INITIALIZED = false;
let INITIALIZATION_PROMISE: Promise<void> | null = null;

const DISCOVERY_TIMEOUT_MS = 2_000;
const REQUEST_TIMEOUT_MS = 60_000;

type RulesetModel = {
  scan?: { ignore?: string[] };
  rules?: Record<string, { enabled?: boolean; severity?: string; thresholds?: Record<string, number> }>;
};

type ScanStatusResponse = {
  job: ScanJob;
  report?: ScanReport;
};

type RulesetsResponse = {
  profiles: string[];
  active_profile: string;
};

export class ApiError extends Error {
  readonly status: number;
  readonly diagnosticId: string | null;
  readonly payload: unknown;

  constructor(
    message: string,
    status: number,
    diagnosticId: string | null = null,
    payload: unknown = null,
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.diagnosticId = diagnosticId;
    this.payload = payload;
  }
}

function isErrorPayload(value: unknown): value is { error?: string; detail?: unknown; diagnostic_id?: unknown } {
  return typeof value === "object" && value !== null;
}

export function extractApiErrorDetails(value: unknown): { message: string | null; diagnosticId: string | null } {
  if (!isErrorPayload(value)) return { message: null, diagnosticId: null };

  const diagnosticId =
    typeof value.diagnostic_id === "string" && value.diagnostic_id.trim()
      ? value.diagnostic_id.trim()
      : null;

  let message: string | null = null;
  if (typeof value.error === "string" && value.error.trim()) {
    message = value.error.trim();
  } else if (typeof value.detail === "string" && value.detail.trim()) {
    message = value.detail.trim();
  } else if (Array.isArray(value.detail)) {
    const messages = value.detail
      .slice(0, 3)
      .map((item) => {
        if (!isErrorPayload(item)) return null;
        const msg =
          typeof (item as { msg?: unknown }).msg === "string"
            ? (item as { msg: string }).msg.trim()
            : "";
        if (!msg) return null;
        const location = Array.isArray((item as { loc?: unknown }).loc)
          ? (item as { loc: unknown[] }).loc.map(String).filter(Boolean).join(".")
          : "";
        return location ? `${location}: ${msg}` : msg;
      })
      .filter((msg): msg is string => Boolean(msg));
    if (messages.length > 0) {
      message = messages.join("; ");
    }
  }

  if (message && diagnosticId) {
    message = `${message} (Diagnostic ID: ${diagnosticId})`;
  }

  return { message, diagnosticId };
}

export function extractApiErrorMessage(value: unknown): string | null {
  return extractApiErrorDetails(value).message;
}

function encodeFilePath(path: string): string {
  return path.replace(/\\/g, "/").split("/").map(encodeURIComponent).join("/");
}

async function fetchWithTimeout(
  input: RequestInfo | URL,
  init: RequestInit = {},
  timeoutMs: number = REQUEST_TIMEOUT_MS,
): Promise<Response> {
  const controller = new AbortController();
  const upstreamSignal = init.signal;
  const abortFromUpstream = () => controller.abort(upstreamSignal?.reason);
  if (upstreamSignal?.aborted) {
    abortFromUpstream();
  } else {
    upstreamSignal?.addEventListener("abort", abortFromUpstream, { once: true });
  }
  const timeout = window.setTimeout(() => controller.abort(new DOMException("Request timed out", "TimeoutError")), timeoutMs);
  try {
    return await fetch(input, { ...init, signal: controller.signal });
  } finally {
    window.clearTimeout(timeout);
    upstreamSignal?.removeEventListener("abort", abortFromUpstream);
  }
}

function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.style.display = "none";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  // Give browser and WebView download handlers time to consume the object URL.
  window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
}

export class ApiClient {
  private static async discoverBrowserApiBase(): Promise<string> {
    const controller = new AbortController();
    try {
      return await Promise.any(
        BROWSER_API_CANDIDATES.map(async (candidate) => {
          const healthUrl = `${candidate.replace(/\/api\/?$/, "")}/api/health`;
          const response = await fetchWithTimeout(
            healthUrl,
            { method: "GET", signal: controller.signal },
            DISCOVERY_TIMEOUT_MS,
          );
          if (response.ok) {
            return candidate.replace(/\/$/, "");
          }
          throw new Error(`Health check returned ${response.status}`);
        }),
      );
    } catch {
      throw new Error(
        "BPD backend is not reachable. Start browser mode with `npm run web`, or start the full app with `npm start`.",
      );
    } finally {
      controller.abort();
    }
  }

  private static async initialize(): Promise<void> {
    if (INITIALIZED) return;

    if (!isTauriRuntime()) {
      API_BASE = await this.discoverBrowserApiBase();
      INITIALIZED = true;
      return;
    }

    // The PyInstaller sidecar can take a while to self-extract on first run.
    // Wait up to ~120s before falling back.
    let retries = 240;
    let lastErr: unknown = null;
    while (retries > 0) {
      try {
        const { invoke } = await import("@tauri-apps/api/core");
        const info = await invoke<{ port: number; token: string }>(
          "get_backend_info",
        );
        API_BASE = `http://localhost:${info.port}/api`;
        SECURITY_TOKEN = info.token;
        INITIALIZED = true;
        return;
      } catch (err) {
        lastErr = err;
        const attempt = 241 - retries;
        if (attempt <= 5 || attempt % 10 === 0 || retries <= 5) {
          console.warn(`Tauri backend discovery attempt failed (${attempt}/240).`);
        }
        retries--;
        if (retries === 0) {
          console.error("Tauri backend discovery gave up.");
        } else {
           await new Promise((resolve) => setTimeout(resolve, 500));
        }
      }
    }

    // In Tauri runtime, don't silently fall back to a default URL.
    // If discovery failed, the sidecar isn't ready (or couldn't spawn).
    throw lastErr instanceof Error ? lastErr : new Error("Backend not ready (discovery failed)");
  }

  private static async ensureInitialized(): Promise<void> {
    if (INITIALIZED) return;
    if (!INITIALIZATION_PROMISE) {
      INITIALIZATION_PROMISE = this.initialize().catch((error: unknown) => {
        INITIALIZATION_PROMISE = null;
        throw error;
      });
    }
    await INITIALIZATION_PROMISE;
  }

  private static async request<T>(
    path: string,
    options?: RequestInit,
    timeoutMs: number = REQUEST_TIMEOUT_MS,
  ): Promise<T> {
    await this.ensureInitialized();

    const headers = new Headers(options?.headers);
    if (options?.body != null && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if (SECURITY_TOKEN && !headers.has("Authorization")) {
      headers.set("Authorization", `Bearer ${SECURITY_TOKEN}`);
    }

    const response = await fetchWithTimeout(
      `${API_BASE}${path}`,
      {
        ...options,
        headers,
      },
      timeoutMs,
    );

    if (!response.ok) {
      const errorPayload: unknown = await response.json().catch(() => null);
      const { message, diagnosticId } = extractApiErrorDetails(errorPayload);
      if (message) {
        throw new ApiError(message, response.status, diagnosticId, errorPayload);
      }
      throw new ApiError(
        `API request failed (${response.status} ${response.statusText || "unknown"})`,
        response.status,
        null,
        errorPayload,
      );
    }

    if (response.status === 204) {
      return undefined as T;
    }
    const responseText = await response.text();
    if (!responseText) {
      return undefined as T;
    }
    try {
      return JSON.parse(responseText) as T;
    } catch {
      throw new Error(`API returned an invalid JSON response (${response.status}).`);
    }
  }

  static async health(): Promise<{ status: string; version: string }> {
    return this.request("/health");
  }

  static async startScan(options: StartScanOptions): Promise<{ job_id: string }> {
    return this.request("/scan", {
      method: "POST",
      body: JSON.stringify({
        path: options.path,
        profile: options.profile ?? options.baseline_profile,
        ruleset_path: options.ruleset_path,
        baseline_profile: options.baseline_profile,
        differential_mode: options.differential_mode ?? false,
        changed_files: options.changed_files,
        pr_mode: options.pr_mode ?? false,
        pr_gate_preset: options.pr_gate_preset,
        selected_rules: options.selected_rules,
        project_context_overrides: options.project_context_overrides,
        runtime_contract_mode: options.runtime_contract_mode ?? "static",
        runtime_route_scope: options.runtime_route_scope ?? "all",
        runtime_base_url: options.runtime_base_url,
        runtime_allow_mutating_probes: options.runtime_allow_mutating_probes ?? false,
        runtime_manual_routes: options.runtime_manual_routes,
      }),
    });
  }

  static async getAiStatus(): Promise<AiProviderStatus> {
    return this.request("/ai/status");
  }

  static async getAiModels(): Promise<{ models: Array<{ id: string; name: string }>; count: number }> {
    return this.request("/ai/models", undefined, 30_000);
  }

  static async runAiAnalysis(jobId: string, request: AiAnalysisRequest): Promise<AiAnalysisResponse> {
    return this.request(`/scan/${jobId}/ai-analyze`, {
      method: "POST",
      body: JSON.stringify(request),
    }, 5 * 60_000);
  }

  static async getLatestAiAnalysis(jobId: string): Promise<AiAnalysisResponse> {
    return this.request(`/scan/${jobId}/ai-analysis`);
  }

  static async suggestProjectContext(
    projectPath: string,
    ruleset?: string,
  ): Promise<ProjectContextSuggestionResponse> {
    return this.request("/context/suggest", {
      method: "POST",
      body: JSON.stringify({
        path: projectPath,
        ruleset_path: ruleset,
      }),
    });
  }

  static async getScanStatus(id: string): Promise<ScanStatusResponse> {
    return this.request(`/scan/${id}`);
  }

  static async getJob(id: string): Promise<ScanJob> {
    const status = await this.getScanStatus(id);
    return status.job;
  }

  static async getReport(id: string): Promise<ScanReport> {
    const status = await this.getScanStatus(id);
    if (!status.report) throw new Error("Report not ready yet");
    return status.report;
  }

  static async getProjectMap(jobId: string): Promise<ProjectMapResponse> {
    return this.request(`/scan/${jobId}/project-map`);
  }

  static async getProjectExplainer(
    jobId: string,
    params?: {
      entry_type?: string;
      entry_id?: string;
      framework?: string;
      problems_only?: boolean;
      include_reverse?: boolean;
    },
  ): Promise<ProjectExplainerResponse> {
    const q = new URLSearchParams();
    if (params?.entry_type) q.set("entry_type", params.entry_type);
    if (params?.entry_id) q.set("entry_id", params.entry_id);
    if (params?.framework) q.set("framework", params.framework);
    if (params?.problems_only) q.set("problems_only", "true");
    if (params?.include_reverse) q.set("include_reverse", "true");
    const suffix = q.toString() ? `?${q.toString()}` : "";
    return this.request(`/scan/${jobId}/project-explainer${suffix}`);
  }

  static async cancelScan(id: string): Promise<{ status: string }> {
    return this.request(`/scan/${id}/cancel`, { method: "POST" });
  }

  static async resetBaseline(id: string): Promise<ScanReport> {
    return this.request(`/scan/${id}/baseline/reset`, { method: "POST" });
  }

  static async saveBaseline(id: string): Promise<ScanReport> {
    return this.request(`/scan/${id}/baseline/save`, { method: "POST" });
  }

  static async getFileFindings(id: string, path: string): Promise<Finding[]> {
    const resp = await this.request<{ findings: Finding[] }>(
      `/scan/${id}/file?path=${encodeURIComponent(path)}`,
    );
    return resp.findings;
  }

  static async getFileContent(id: string, path: string): Promise<{ path: string; content: string; size: number }> {
    return this.request(`/scan/${id}/file/content?path=${encodeURIComponent(path)}`);
  }

  static async getAnalysisContext(id: string, path: string): Promise<AnalysisContextDebug> {
    return this.request(`/scan/${id}/analysis-context?file=${encodeURIComponent(path)}`);
  }

  static async submitFindingFeedback(
    fingerprint: string,
    feedbackType: "false_positive" | "not_actionable" | "correct",
    jobId?: string,
  ): Promise<{ status: string; retry_after?: number }> {
    const path = jobId
      ? `/scan/${encodeURIComponent(jobId)}/findings/${encodeURIComponent(fingerprint)}/feedback`
      : `/findings/${encodeURIComponent(fingerprint)}/feedback`;
    return this.request(path, {
      method: "POST",
      body: JSON.stringify({ feedback_type: feedbackType }),
    });
  }

  static async getFeedbackSummary(projectHash?: string): Promise<FeedbackSummaryResult> {
    const query = projectHash ? `?project_hash=${encodeURIComponent(projectHash)}` : "";
    return this.request(`/feedback/summary${query}`);
  }

  static async explainFinding(jobId: string, fingerprint: string): Promise<FindingExplainResult> {
    return this.request(`/scan/${jobId}/findings/${encodeURIComponent(fingerprint)}/explain`);
  }

  static async suggestFixForFinding(jobId: string, fingerprint: string): Promise<FindingFixSuggestionResult> {
    return this.request(`/scan/${jobId}/findings/${encodeURIComponent(fingerprint)}/suggest-fix`);
  }

  static async updateFindingStatus(
    jobId: string,
    fingerprint: string,
    status: "open" | "in_progress" | "fixed" | "skipped",
    note?: string,
  ): Promise<FindingStatusUpdateResult> {
    return this.request(`/scan/${jobId}/findings/${encodeURIComponent(fingerprint)}/status`, {
      method: "POST",
      body: JSON.stringify({ status, note: note ?? "" }),
    });
  }

  static async getTrends(id: string, limit: number = 10): Promise<{
    direction: "improving" | "regressing" | "stable" | "insufficient_data";
    score_change: number;
    chart_data: Array<{ date: string; score: number; findings: number; grade: string }>;
    first_scan?: { overall_score: number; grade: string; total_findings: number };
    last_scan?: { overall_score: number; grade: string; total_findings: number };
  }> {
    return this.request(`/scan/${id}/trends?limit=${limit}`);
  }

  static async getHistory(id: string, limit: number = 10): Promise<{
    project_path: string;
    project_hash: string;
    scans: Array<{
      job_id: string;
      timestamp: string;
      overall_score: number;
      grade: string;
      total_findings: number;
    }>;
    total_scans: number;
  }> {
    return this.request(`/scan/${id}/history?limit=${limit}`);
  }

  static async saveScanHistory(id: string): Promise<HistorySaveResult> {
    return this.request(`/scan/${id}/history/save`, { method: "POST" });
  }

  static async listHistoryProjects(): Promise<HistoryProjectsResult> {
    return this.request("/history/projects");
  }

  static async clearScanHistory(id: string): Promise<{ status: string }> {
    return this.request(`/scan/${id}/history`, { method: "DELETE" });
  }

  static async getCategoryTrend(
    id: string,
    category: string,
    limit: number = 10,
  ): Promise<CategoryTrendResult> {
    return this.request(`/scan/${id}/trends/category/${encodeURIComponent(category)}?limit=${limit}`);
  }

  static async getRuleset(): Promise<RulesetModel> {
    return this.request("/ruleset");
  }

  static async updateRuleset(ruleset: RulesetModel | null): Promise<{ status: string }> {
    return this.request("/ruleset", {
      method: "PUT",
      body: JSON.stringify(ruleset),
    });
  }

  static async listRulesets(): Promise<RulesetsResponse> {
    return this.request("/rulesets");
  }

  static async setActiveRulesetProfile(name: string): Promise<RulesetsResponse> {
    return this.request("/rulesets/active", {
      method: "PUT",
      body: JSON.stringify({ name }),
    });
  }

  static async getRuleMetadata(): Promise<RuleMetadataResponse> {
    return this.request("/rules/metadata");
  }

  static async subscribeToJob(
    id: string,
    onUpdate: (job: ScanJob) => void,
    onError?: (err: unknown) => void,
  ) {
    await this.ensureInitialized();

    const url = `${API_BASE}/scan/${id}/events`;
    let activeController: AbortController | null = null;
    let reconnectTimer: number | null = null;
    let reconnectAttempts = 0;
    let closed = false;

    const scheduleReconnect = () => {
      if (closed || reconnectTimer !== null) return;
      reconnectAttempts += 1;
      const delay = Math.min(10_000, 500 * 2 ** Math.min(reconnectAttempts, 5));
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = null;
        void connect();
      }, delay);
    };

    const handleEventBlock = (block: string) => {
      const data = block
        .split(/\r?\n/)
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).trimStart())
        .join("\n");
      if (!data || data === "[DONE]") return;
      try {
        const parsed = JSON.parse(data) as ScanJob;
        reconnectAttempts = 0;
        onUpdate(parsed);
        if (
          parsed.status === "completed" ||
          parsed.status === "failed" ||
          parsed.status === "cancelled"
        ) {
          closed = true;
          activeController?.abort();
        }
      } catch (err) {
        onError?.(err);
      }
    };

    const connect = async () => {
      if (closed) return;
      const controller = new AbortController();
      activeController = controller;
      try {
        const headers = new Headers();
        if (SECURITY_TOKEN) {
          headers.set("Authorization", `Bearer ${SECURITY_TOKEN}`);
        }
        const response = await fetch(url, {
          method: "GET",
          headers,
          signal: controller.signal,
          cache: "no-store",
        });
        if (!response.ok) {
          throw new Error(`Progress stream failed (${response.status})`);
        }
        if (!response.body) {
          throw new Error("Progress stream returned no readable body");
        }

        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        while (!closed) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const blocks = buffer.split(/\r?\n\r?\n/);
          buffer = blocks.pop() ?? "";
          for (const block of blocks) {
            handleEventBlock(block);
            if (closed) break;
          }
        }
        buffer += decoder.decode();
        if (buffer.trim()) handleEventBlock(buffer);
        if (!closed) scheduleReconnect();
      } catch (err) {
        if (!closed && !(err instanceof DOMException && err.name === "AbortError")) {
          onError?.(err);
          scheduleReconnect();
        }
      } finally {
        if (activeController === controller) {
          activeController = null;
        }
      }
    };

    void connect();

    return () => {
      closed = true;
      activeController?.abort();
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
    };
  }

  // ==================== AUTO-FIX API ====================

  static async getFixSuggestions(jobId: string): Promise<{
    fixes: Record<string, FixSuggestion[]>;
    total_files: number;
    total_fixes: number;
  }> {
    return this.request(`/scan/${jobId}/fixes`);
  }

  static async getFileFixSuggestions(jobId: string, filePath: string): Promise<{
    file: string;
    fixes: FixSuggestion[];
    total: number;
  }> {
    return this.request(`/scan/${jobId}/fixes/${encodeFilePath(filePath)}`);
  }

  static async applyFix(
    jobId: string,
    filePath: string,
    lineStart?: number,
    dryRun: boolean = true,
    fingerprint?: string,
  ): Promise<ApplyFixResult> {
    const params = new URLSearchParams();
    if (typeof lineStart === "number") params.set("line_start", String(lineStart));
    if (fingerprint) params.set("fingerprint", fingerprint);
    params.set("dry_run", String(dryRun));
    return this.request(
      `/scan/${jobId}/fixes/${encodeFilePath(filePath)}/apply?${params.toString()}`,
      { method: "POST" },
    );
  }

  static async getFixHistory(jobId: string): Promise<FixHistoryList> {
    return this.request(`/scan/${jobId}/fixes/history`);
  }

  static async undoFix(jobId: string, entryId: string): Promise<UndoFixResult> {
    return this.request(`/scan/${jobId}/fixes/history/${encodeURIComponent(entryId)}/undo`, {
      method: "POST",
    });
  }

  static async redoFix(jobId: string, entryId: string): Promise<RedoFixResult> {
    return this.request(`/scan/${jobId}/fixes/history/${encodeURIComponent(entryId)}/redo`, {
      method: "POST",
    });
  }

  // ==================== REMEDIATION RUNS API ====================

  static async createRemediationRun(
    jobId: string,
    options: { selected_fingerprints?: string[]; use_top_n?: number | null; label?: string | null },
  ): Promise<RemediationRun> {
    return this.request(`/scan/${jobId}/remediation-runs`, {
      method: "POST",
      body: JSON.stringify({
        selected_fingerprints: options.selected_fingerprints ?? [],
        use_top_n: options.use_top_n ?? null,
        label: options.label ?? null,
      }),
    });
  }

  static async listRemediationRuns(jobId: string): Promise<{ runs: RemediationRun[]; total: number }> {
    return this.request(`/scan/${jobId}/remediation-runs`);
  }

  static async getRemediationRun(runId: string): Promise<RemediationRun> {
    return this.request(`/remediation-runs/${encodeURIComponent(runId)}`);
  }

  static async getRemediationAgentPackage(runId: string): Promise<RemediationAgentPackage> {
    return this.request(`/remediation-runs/${encodeURIComponent(runId)}/agent-package`);
  }

  static async recordRemediationEvidence(
    runId: string,
    taskId: string,
    payload: {
      agent_notes: string;
      files_changed: string[];
      strategy_applied: string;
      project_hash?: string;
      dispositions?: Array<{
        fingerprint: string;
        status: FindingDispositionStatus;
        evidence: string;
        ticket?: string;
      }>;
    },
  ): Promise<{ recorded: boolean; ledger_seq: number; run: RemediationRun }> {
    return this.request(`/remediation-runs/${encodeURIComponent(runId)}/tasks/${encodeURIComponent(taskId)}/evidence`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  static async verifyRemediationRun(runId: string): Promise<{
    verification_started: boolean;
    results: VerificationResult[];
    run: RemediationRun;
  }> {
    return this.request(`/remediation-runs/${encodeURIComponent(runId)}/verify`, { method: "POST" });
  }

  static async startRemediationRescan(runId: string): Promise<{ rescan_job_id: string; status: string }> {
    return this.request(`/remediation-runs/${encodeURIComponent(runId)}/rescan`, { method: "POST" });
  }

  static async compareRemediationRescan(runId: string, rescanJobId: string): Promise<RescanComparison> {
    return this.request(`/remediation-runs/${encodeURIComponent(runId)}/rescan/compare`, {
      method: "POST",
      body: JSON.stringify({ rescan_job_id: rescanJobId }),
    });
  }

  static async detectProjectChanges(
    projectPath: string,
    files?: string[],
  ): Promise<ProjectChangesResult> {
    return this.request("/project/changes", {
      method: "POST",
      body: JSON.stringify({
        path: projectPath,
        files,
      }),
    });
  }

  // ==================== INCREMENTAL SCAN API ====================

  static async getIncrementalStatus(jobId: string): Promise<IncrementalStatus> {
    return this.request(`/scan/${jobId}/incremental/status`);
  }

  static async detectFileChanges(
    jobId: string,
    files?: string[],
  ): Promise<FileChangesResult> {
    const params = files ? `?files=${encodeURIComponent(files.join(","))}` : "";
    return this.request(`/scan/${jobId}/incremental/changes${params}`);
  }

  static async updateIncrementalManifest(
    jobId: string,
    files?: string[],
  ): Promise<{ status: string; files_updated: number; manifest: IncrementalStatus }> {
    const params = files ? `?files=${encodeURIComponent(files.join(","))}` : "";
    return this.request(`/scan/${jobId}/incremental/update${params}`, { method: "POST" });
  }

  static async clearIncrementalManifest(jobId: string): Promise<{ status: string }> {
    return this.request(`/scan/${jobId}/incremental/manifest`, { method: "DELETE" });
  }

  // ==================== PR GATE API ====================

  static async runPRGate(
    jobId: string,
    preset?: string,
  ): Promise<PRGateResult> {
    return this.request(`/scan/${jobId}/pr-gate${preset ? `?preset=${preset}` : ""}`);
  }

  // ==================== SARIF EXPORT API ====================

  static async exportSarif(jobId: string): Promise<SarifExport> {
    return this.request(`/scan/${jobId}/sarif`);
  }

  static async downloadSarif(jobId: string): Promise<void> {
    await this.ensureInitialized();
    const headers = new Headers();
    if (SECURITY_TOKEN) headers.set("Authorization", `Bearer ${SECURITY_TOKEN}`);
    const response = await fetchWithTimeout(`${API_BASE}/scan/${jobId}/sarif?download=true`, {
      headers,
    });
    if (!response.ok) throw new Error("Failed to download SARIF");
    const blob = await response.blob();
    triggerBlobDownload(blob, `scan-${jobId}.sarif.json`);
  }

  static async downloadAgentRulesZip(jobId: string, options?: { includeCatalog?: boolean }): Promise<void> {
    await this.ensureInitialized();
    const headers = new Headers();
    if (SECURITY_TOKEN) headers.set("Authorization", `Bearer ${SECURITY_TOKEN}`);
    const query = options?.includeCatalog ? "?include_catalog=true" : "";
    const response = await fetchWithTimeout(`${API_BASE}/scan/${jobId}/agent-rules/download.zip${query}`, {
      headers,
    });
    if (!response.ok) throw new Error("Failed to download AI agent rules ZIP");
    const blob = await response.blob();
    triggerBlobDownload(blob, `bpd-agent-rules-pack-${jobId}.zip`);
  }

  // ==================== BASELINE API ====================

  static async compareBaseline(jobId: string): Promise<BaselineCompareResult> {
    return this.request(`/scan/${jobId}/baseline`);
  }

  // ==================== SUPPRESSION API ====================

  static async getSuppressions(jobId: string): Promise<SuppressionListResult> {
    return this.request(`/scan/${jobId}/suppressions`);
  }

  static async addSuppression(
    jobId: string,
    suppression: AddSuppressionRequest,
  ): Promise<SuppressionResult> {
    return this.request(`/scan/${jobId}/suppressions`, {
      method: "POST",
      body: JSON.stringify(suppression),
    });
  }

  static async removeSuppression(
    jobId: string,
    suppressionId: string,
  ): Promise<{ status: string }> {
    return this.request(`/scan/${jobId}/suppressions/${encodeURIComponent(suppressionId)}`, {
      method: "DELETE",
    });
  }

  static async clearExpiredSuppressions(jobId: string): Promise<{ status: string; removed_count: number }> {
    return this.request(`/scan/${jobId}/suppressions/clear-expired`, { method: "POST" });
  }

  // ==================== AST CACHE API ====================

  static async getAstCacheStats(jobId: string): Promise<AstCacheStats> {
    return this.request(`/scan/${jobId}/ast-cache/stats`);
  }

  static async clearAstCache(jobId: string): Promise<{ status: string; files_removed: number }> {
    return this.request(`/scan/${jobId}/ast-cache`, { method: "DELETE" });
  }

  static async invalidateAstCache(jobId: string, filePath: string): Promise<{ status: string; file: string }> {
    return this.request(`/scan/${jobId}/ast-cache/invalidate?file_path=${encodeURIComponent(filePath)}`, {
      method: "POST",
    });
  }

  // ==================== RUNTIME CONTRACT GUARD API ====================

  static async getRuntimeContracts(jobId: string): Promise<RuntimeContractSummary> {
    return this.request(`/scan/${jobId}/runtime-contracts`);
  }

  static async getRuntimeContractTests(jobId: string): Promise<{
    tests: GeneratedContractTest[];
    total: number;
    generated_tests: number;
  }> {
    return this.request(`/scan/${jobId}/runtime-contracts/tests`);
  }

  // ==================== AI AGENT RULES API ====================

  static async getAgentRules(jobId: string, options?: { includeCatalog?: boolean }): Promise<AgentRulesPreview> {
    const query = options?.includeCatalog ? "?include_catalog=true" : "";
    return this.request(`/scan/${jobId}/agent-rules${query}`);
  }

  static async writeAgentRules(
    jobId: string,
    options?: { dryRun?: false; includeCatalog?: boolean },
  ): Promise<AgentRulesWriteResult>;
  static async writeAgentRules(
    jobId: string,
    options: { dryRun: true; includeCatalog?: boolean },
  ): Promise<AgentRulesDryRunResult>;
  static async writeAgentRules(
    jobId: string,
    options?: { dryRun?: boolean; includeCatalog?: boolean },
  ): Promise<AgentRulesWriteResult | AgentRulesDryRunResult> {
    const params = new URLSearchParams();
    if (options?.dryRun) params.set("dry_run", "true");
    if (options?.includeCatalog) params.set("include_catalog", "true");
    const query = params.toString() ? `?${params.toString()}` : "";
    return this.request(`/scan/${jobId}/agent-rules/write${query}`, { method: "POST" });
  }

  static async acceptAgentRulesBaseline(jobId: string): Promise<AgentRulesBaselineResult> {
    return this.request(`/scan/${jobId}/agent-rules/accept-baseline`, { method: "POST" });
  }
}

// ==================== TYPE DEFINITIONS ====================

export interface StartScanOptions {
  path: string;
  profile?: string;
  ruleset_path?: string;
  baseline_profile?: string;
  differential_mode?: boolean;
  changed_files?: string[];
  pr_mode?: boolean;
  pr_gate_preset?: "startup" | "balanced" | "strict" | string;
  selected_rules?: string[];
  project_context_overrides?: ScanProjectContextOverrides;
  runtime_contract_mode?: RuntimeContractMode;
  runtime_route_scope?: RuntimeRouteScope;
  runtime_base_url?: string;
  runtime_allow_mutating_probes?: boolean;
  runtime_manual_routes?: string[];
}

export interface AiProviderStatus {
  configured: boolean;
  provider: string;
  model: string;
  endpoint: string;
  models_endpoint: string;
  allowed_models: string[];
  external_data_requires_consent: boolean;
  source_upload_requires_consent: boolean;
  privacy_notice: string;
  configuration_error?: string | null;
}

export interface AiAnalysisRequest {
  goal: string;
  detect_false_positives: boolean;
  include_source: boolean;
  external_data_acknowledged: boolean;
  source_upload_acknowledged: boolean;
  model?: string;
  max_findings: number;
  force?: boolean;
}

export interface AiFindingDecision {
  fingerprint: string;
  rule_id: string;
  file: string;
  line?: number | null;
  severity: string;
  classification: string;
  verdict: "fix" | "verify" | "likely_false_positive" | "defer";
  confidence: "high" | "medium" | "low";
  summary: string;
  evidence: string[];
  rationale: string;
  recommended_action: string;
  origin: "model" | "not_assessed";
}

export interface AiAnalysisCoverage {
  total_findings: number;
  selected_findings: number;
  model_assessed_findings: number;
  not_assessed_findings: number;
  omitted_findings: number;
  source_files_included: number;
  source_snippets_included: number;
  source_snippets_omitted: number;
  redactions_applied: number;
  batches_total: number;
  batches_succeeded: number;
  batches_failed: number;
}

export interface AiAnalysisResponse {
  job_id: string;
  provider: string;
  model: string;
  generated_at: string;
  analysis_quality: "complete" | "partial" | "not_required";
  cached: boolean;
  source_shared: boolean;
  summary: string[];
  decisions: AiFindingDecision[];
  patterns: string[];
  warnings: string[];
  coverage: AiAnalysisCoverage;
  usage: Record<string, number>;
  analysis: string;
}

export interface FixSuggestion {
  rule_id: string;
  fingerprint?: string;
  title: string;
  description: string;
  original_code: string;
  fixed_code: string;
  line_start: number;
  line_end: number;
  confidence: number;
  auto_applicable: boolean;
  strategy?: "safe" | "risky" | "refactor" | string;
  confidence_breakdown?: Record<string, number>;
  why_correct_for_project?: string;
  risk_notes?: string;
  requires_human_review?: boolean;
  diff: string;
}

export interface FindingExplainResult {
  fingerprint: string;
  rule_id: string;
  file: string;
  line_start: number;
  title: string;
  severity: string;
  classification: string;
  why_flagged: string;
  why_not_ignored: string;
  evidence_signals: string[];
  trust: Record<string, unknown>;
}

export interface FindingFixSuggestionResult {
  fingerprint: string;
  rule_id: string;
  has_fix: boolean;
  fix: FixSuggestion | null;
}

export interface FindingStatusUpdateResult {
  status: string;
  fingerprint: string;
  rule_id: string;
  finding_status: "open" | "in_progress" | "fixed" | "skipped" | string;
  note: string;
  memory_updated_at: string;
  project_hash: string;
}

export interface FeedbackSummaryResult {
  by_rule: Record<
    string,
    {
      false_positive: number;
      not_actionable: number;
      correct: number;
    }
  >;
}

export interface HistorySaveResult {
  status: string;
  job_id: string;
  overall_score: number;
  grade: string;
  total_findings: number;
}

export interface HistoryProjectsResult {
  projects: Array<{
    project_hash: string;
    project_path: string;
    scan_count: number;
    last_scan: string | null;
  }>;
  total: number;
}

export interface CategoryTrendResult {
  category: string;
  chart_data: Array<{ date: string; score: number }>;
}

export interface ApplyFixResult {
  status: "applied" | "preview";
  file: string;
  line_start: number;
  original_code: string;
  fixed_code: string;
  diff: string;
  new_content?: string;
  history_entry?: FixHistoryEntry | null;
}

export interface FixHistoryEntry {
  id: string;
  job_id: string;
  project_hash: string;
  project_path: string;
  file: string;
  line_start: number;
  rule_id: string;
  title: string;
  before_hash: string;
  after_hash: string;
  applied_at: string;
  undone: boolean;
  undone_at: string | null;
  redone_at: string | null;
}

export interface FixHistoryList {
  entries: FixHistoryEntry[];
  total: number;
}

export interface UndoFixResult {
  status: "undone";
  entry: FixHistoryEntry;
}

export interface RedoFixResult {
  status: "redone";
  entry: FixHistoryEntry;
}

export type FixStrategy =
  | "safe_edit"
  | "guided_edit"
  | "manual_review"
  | "defer"
  | "suppress_with_evidence"
  | string;

export type RemediationTaskState =
  | "pending"
  | "in_progress"
  | "verified"
  | "complete"
  | "blocked"
  | "skipped"
  | string;

export type FindingDispositionStatus =
  | "pending"
  | "fixed"
  | "confirmed_false_positive"
  | "intentional_deviation"
  | "deferred_with_ticket"
  | "blocked"
  | "stale_or_not_reproduced"
  | string;

export interface FindingDispositionRecord {
  fingerprint: string;
  status: FindingDispositionStatus;
  evidence: string;
  ticket: string;
  decided_at: string | null;
}

export interface TaskEvidence {
  agent_notes: string;
  files_changed: string[];
  strategy_applied: string;
  recorded_at: string;
}

export interface RemediationFindingRef {
  fingerprint: string;
  rule_id: string;
  file_path: string;
  line: number | null;
  severity: string;
  severity_weight: number;
  confidence: string;
  fix_suggestion: string;
  false_positive_notes: string;
  related_rules: string[];
}

export interface FixRanking {
  strategy: FixStrategy;
  rank_score: number;
  rationale: string;
  risk_level: "low" | "medium" | "high" | string;
  estimated_effort: "minutes" | "hours" | "days" | string;
  acceptance_checks: string[];
}

export interface RemediationTask {
  task_id: string;
  group_key: string;
  group_strategy: string;
  state: RemediationTaskState;
  findings: RemediationFindingRef[];
  affected_files: string[];
  fix_rankings: FixRanking[];
  chosen_strategy: FixStrategy;
  risk_notes: string[];
  verification_commands: string[];
  verification_passed: boolean;
  evidence: TaskEvidence[];
  agent_brief: string;
  created_at: string;
  updated_at: string;
}

export interface VerificationResult {
  command: string;
  cwd: string;
  started_at: string;
  completed_at: string | null;
  exit_code: number | null;
  stdout_truncated: string;
  stderr_truncated: string;
  timed_out: boolean;
  command_not_found: boolean;
  policy_allowed: boolean;
  policy_reason: string;
  task_ids: string[];
  scope_files: string[];
}

export interface RescanComparison {
  baseline_scan_id: string;
  rescan_scan_id: string;
  resolved_fingerprints: string[];
  unchanged_fingerprints: string[];
  new_fingerprints: string[];
  score_delta: Record<string, number>;
  severity_deltas: Record<string, number>;
  relocated_fingerprints: Record<string, string>;
  blocking_new_fingerprints: string[];
  gate_passed: boolean;
  gate_reason: string;
  run?: RemediationRun;
}

export interface RemediationRun {
  run_id: string;
  source_job_id: string;
  project_path: string;
  project_hash: string;
  status: "draft" | "active" | "verifying" | "complete" | string;
  selected_fingerprints: string[];
  tasks: RemediationTask[];
  dispositions: Record<string, FindingDispositionRecord>;
  verification_results: VerificationResult[];
  rescan_comparison: RescanComparison | null;
  completion_checks: Record<string, boolean>;
  warnings: string[];
  created_at: string;
  updated_at: string;
}

export interface RemediationAgentPackage {
  markdown: string;
  json_payload: Record<string, unknown>;
  files: {
    "REMEDIATION.md": string;
    "agent-package.json": string;
  };
}

export interface IncrementalStatus {
  exists?: boolean;
  manifest_path?: string;
  total_files: number;
  total_size?: number;
  total_size_mb?: number;
  created_at?: string | null;
  updated_at?: string | null;
  last_scan_time?: string | null;
  cache_size_bytes?: number;
  last_detection?: {
    current_files?: number;
    metadata_fast_paths?: number;
    content_hashes?: number;
  };
}

export interface FileChangesResult {
  project_path: string;
  files_considered?: number;
  detection_stats?: {
    current_files: number;
    metadata_fast_paths: number;
    content_hashes: number;
  };
  changes: {
    added: string[];
    modified: string[];
    deleted: string[];
    unchanged: string[];
  };
  total_changed: number;
  total_unchanged: number;
}

export interface ProjectChangesResult extends FileChangesResult {
  manifest: IncrementalStatus;
}

export interface PRGateResult {
  passed: boolean;
  preset: string;
  profile: string;
  reason: string;
  baseline_has_previous: boolean;
  baseline_path: string;
  total_new_findings: number;
  eligible_new_findings: number;
  blocking_findings_count: number;
  blocking_fingerprints: string[];
  blocking_findings: Array<{
    rule_id: string;
    severity: string;
    file: string;
    line_start: number;
    title: string;
  }>;
  by_severity: Record<string, number>;
  by_rule: Record<string, number>;
}

export interface SarifExport {
  version: string;
  runs: Array<{
    tool: { name: string; version: string };
    results: Array<{
      ruleId: string;
      level: string;
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region: { startLine: number };
        };
      }>;
    }>;
  }>;
}

export interface BaselineCompareResult {
  profile: string;
  baseline_path: string;
  has_baseline: boolean;
  new_findings_count: number;
  resolved_findings_count: number;
  unchanged_findings_count: number;
  new_finding_fingerprints: string[];
  resolved_finding_fingerprints: string[];
  unchanged_finding_fingerprints: string[];
  new_counts_by_severity: Record<string, number>;
  resolved_counts_by_severity: Record<string, number>;
  unchanged_counts_by_severity: Record<string, number>;
}

export interface AstCacheStats {
  total_files: number;
  total_size_bytes: number;
  total_size_mb: number;
  total_parse_time_ms: number;
  avg_parse_time_ms: number;
  by_language: Record<string, number>;
  tree_sitter_available: boolean;
  memory_tree_entries: number;
  memory_tree_hits: number;
  persistent_metadata_hits: number;
  parses: number;
  parse_failures: number;
}

export interface RuleMetadataResponse {
  summary?: {
    canonical_rule_count: number;
    ui_rule_count: number;
    discovered_rule_count: number;
    internal_alias_count: number;
    severity_counts?: Record<"critical" | "high" | "medium" | "low", number>;
    category_counts?: Record<"security" | "performance" | "architecture" | "quality" | "accessibility", number>;
    score?: {
      overall: number;
      security: number;
      performance: number;
      architecture: number;
      quality: number;
      accessibility: number;
    };
    internal_aliases: Array<{
      id: string;
      name?: string;
      target: string;
      target_name?: string;
    }>;
  };
  layers: Array<{
    id: string;
    label: string;
    description: string;
    icon: string;
    categories: Array<{
      id: string;
      label: string;
      description: string;
      rules: RuleV2[];
    }>;
  }>;
}
