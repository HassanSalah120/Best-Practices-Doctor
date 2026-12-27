import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { RefreshCw, X } from "lucide-react";
import { WelcomeScreen } from "@/screens/WelcomeScreen";
import { ProgressScreen } from "@/screens/ProgressScreen";
import { ReportScreen } from "@/screens/ReportScreen";
import { RulesetScreen } from "@/screens/RulesetScreen";
import { AdvancedProfileConfig } from "@/components/AdvancedProfileConfig";
import { Button } from "@/components/ui/button";
import { ApiClient, type StartScanOptions } from "@/lib/api";
import { WorkspaceShell } from "@/components/workspace/WorkspaceShell";
import type { ScanProjectContextOverrides } from "@/types/api";

type ViewState = "welcome" | "progress" | "report" | "ruleset" | "advanced";
type BackendStatus = "checking" | "ready" | "offline";

const VIEW_COPY: Record<ViewState, { title: string; description: string }> = {
  welcome: {
    title: "Launch a new audit",
    description: "Choose a codebase, set the scan profile, and start a structured review workspace.",
  },
  progress: {
    title: "Live scan telemetry",
    description: "Monitor discovery, parsing, and scoring in one place while the backend builds the report.",
  },
  report: {
    title: "Engineering report workspace",
    description: "Move from findings to execution with one organized review surface instead of disconnected cards.",
  },
  ruleset: {
    title: "Ruleset controls",
    description: "Tune boundaries and thresholds before the next scan without losing the rest of the workspace context.",
  },
  advanced: {
    title: "Advanced profile configuration",
    description: "Select specific rules to run for a custom scan profile.",
  },
};

const FLOW_STEPS: Array<{ id: "welcome" | "progress" | "report"; label: string }> = [
  { id: "welcome", label: "Setup" },
  { id: "progress", label: "Scan" },
  { id: "report", label: "Report" },
];

function App() {
  const [view, setView] = useState<ViewState>("welcome");
  const [jobId, setJobId] = useState<string | null>(null);
  const [activeProfile, setActiveProfile] = useState<string>("balanced");
  const [availableProfiles, setAvailableProfiles] = useState<string[]>(["startup", "balanced", "strict", "advanced"]);
  const [backendStatus, setBackendStatus] = useState<BackendStatus>("checking");
  const [selectedRules, setSelectedRules] = useState<Set<string>>(new Set());
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [projectContextOverrides, setProjectContextOverrides] = useState<ScanProjectContextOverrides | undefined>(
    undefined,
  );
  const startScanInFlightRef = useRef(false);
  const backendCheckInFlightRef = useRef(false);

  const refreshBackend = useCallback(async (showCheckingState = true) => {
    if (backendCheckInFlightRef.current) {
      return;
    }
    backendCheckInFlightRef.current = true;
    if (showCheckingState) {
      setBackendStatus("checking");
    }
    try {
      await ApiClient.health();
      setBackendStatus("ready");
      try {
        const response = await ApiClient.listRulesets();
        if (response.active_profile) setActiveProfile(response.active_profile);
        if (Array.isArray(response.profiles) && response.profiles.length > 0) {
          setAvailableProfiles(Array.from(new Set([...response.profiles, "advanced"])));
        }
      } catch {
        // The analyzer is healthy, so retain local profile defaults if ruleset loading fails.
      }
    } catch {
      setBackendStatus("offline");
    } finally {
      backendCheckInFlightRef.current = false;
    }
  }, []);

  useEffect(() => {
    if (errorMessage) {
      const timer = setTimeout(() => setErrorMessage(null), 5000);
      return () => clearTimeout(timer);
    }
  }, [errorMessage]);

  useEffect(() => {
    const handleWindowError = (event: ErrorEvent) => {
      setErrorMessage(event.error instanceof Error ? event.error.message : event.message || "Unexpected application error");
    };
    const handleUnhandledRejection = (event: PromiseRejectionEvent) => {
      setErrorMessage(event.reason instanceof Error ? event.reason.message : "An asynchronous operation failed unexpectedly");
    };
    window.addEventListener("error", handleWindowError);
    window.addEventListener("unhandledrejection", handleUnhandledRejection);
    return () => {
      window.removeEventListener("error", handleWindowError);
      window.removeEventListener("unhandledrejection", handleUnhandledRejection);
    };
  }, []);

  useEffect(() => {
    void refreshBackend();
  }, [refreshBackend]);

  useEffect(() => {
    if (backendStatus !== "offline") {
      return;
    }
    const retryTimer = window.setTimeout(() => {
      void refreshBackend(false);
    }, 5_000);
    return () => window.clearTimeout(retryTimer);
  }, [backendStatus, refreshBackend]);


  const startScan = async (options: StartScanOptions) => {
    if (startScanInFlightRef.current) {
      return;
    }
    startScanInFlightRef.current = true;
    try {
      const selectedProfile = options.profile ?? options.baseline_profile ?? activeProfile;
      const scanOptions: StartScanOptions = {
        ...options,
        profile: selectedProfile && selectedProfile !== "advanced" ? selectedProfile : undefined,
      };
      if (selectedProfile && selectedProfile !== "advanced") {
        setActiveProfile(selectedProfile);
      }

      const { job_id } = await ApiClient.startScan(scanOptions);
      setBackendStatus("ready");
      setProjectContextOverrides(options.project_context_overrides);
      setJobId(job_id);
      setView("progress");
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to start scan");
    } finally {
      startScanInFlightRef.current = false;
    }
  };

  const rescan = (newJobId: string) => {
    setJobId(newJobId);
    setView("progress");
  };

  const reset = () => {
    setJobId(null);
    setView("welcome");
  };

  const flowView = view === "ruleset" || view === "advanced" ? (jobId ? "report" : "welcome") : view;
  const currentViewCopy = VIEW_COPY[view];
  const activeFlowIndex = FLOW_STEPS.findIndex((step) => step.id === flowView);

  const flowItems = useMemo(
    () =>
      FLOW_STEPS.map((step, index) => ({
        ...step,
        isActive: index === activeFlowIndex,
        isComplete: index < activeFlowIndex,
      })),
    [activeFlowIndex],
  );

  const backendStatusLabel =
    backendStatus === "ready"
      ? "Analyzer online"
      : backendStatus === "offline"
        ? "Analyzer unavailable"
        : "Checking backend";

  const backendDescription =
    backendStatus === "ready"
      ? "Ready to launch scans and stream progress."
      : backendStatus === "offline"
        ? "The local analysis service did not respond. New scans will fail until it is reachable."
        : "Trying to connect to the local analysis service.";

  return (
    <WorkspaceShell
      title={currentViewCopy.title}
      description={currentViewCopy.description}
      backendStatusLabel={backendStatusLabel}
      backendDescription={backendDescription}
      activeProfile={activeProfile}
      jobId={jobId}
      flowItems={flowItems}
      showNewScanAction={view !== "welcome" && view !== "progress"}
      showRulesetAction={view !== "ruleset" && view !== "progress"}
      showCloseSettingsAction={view === "ruleset"}
      onReset={reset}
      onOpenRuleset={() => setView("ruleset")}
      onCloseSettings={() => setView(jobId ? "report" : "welcome")}
    >
      {errorMessage && (
        <div className="fixed bottom-4 right-4 z-50 animate-in fade-in slide-in-from-bottom-4" role="alert">
          <div className="bg-red-500 text-white px-4 py-3 rounded-lg shadow-lg flex items-center gap-3 border border-red-600">
            <span className="text-sm font-medium">{errorMessage}</span>
            <button
              type="button"
              onClick={() => setErrorMessage(null)}
              className="text-white/80 hover:text-white transition-colors"
              aria-label="Dismiss error"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}
      {backendStatus !== "ready" && (
        <div
          className="mb-5 flex flex-col gap-3 rounded-xl border border-amber-400/20 bg-amber-400/10 px-4 py-3 text-sm text-amber-50 sm:flex-row sm:items-center sm:justify-between"
          role="status"
        >
          <span>
            {backendStatus === "checking"
              ? "Connecting to the bundled analyzer service…"
              : "The analyzer is unavailable. Automatic reconnection is active."}
          </span>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={backendStatus === "checking"}
            onClick={() => void refreshBackend()}
          >
            <RefreshCw className={`mr-2 h-4 w-4 ${backendStatus === "checking" ? "animate-spin" : ""}`} />
            {backendStatus === "checking" ? "Connecting" : "Retry now"}
          </Button>
        </div>
      )}
      {view === "welcome" && (
        <WelcomeScreen
          onStartScan={startScan}
          initialProfile={activeProfile}
          initialProjectContextOverrides={projectContextOverrides}
          availableProfiles={availableProfiles}
          onProfileChange={setActiveProfile}
          onOpenRuleset={() => setView("ruleset")}
          onOpenAdvancedConfig={() => setView("advanced")}
          selectedRules={selectedRules}
        />
      )}
      {view === "progress" && jobId && (
        <ProgressScreen jobId={jobId} onComplete={() => setView("report")} onCancel={reset} />
      )}
      {view === "report" && jobId && (
        <ReportScreen
          jobId={jobId}
          onBack={reset}
          onRescan={rescan}
          projectContextOverrides={projectContextOverrides}
        />
      )}
      {view === "ruleset" && <RulesetScreen onBack={() => setView(jobId ? "report" : "welcome")} />}
      {view === "advanced" && (
        <AdvancedProfileConfig
          selectedRules={selectedRules}
          onSelectedRulesChange={setSelectedRules}
          onBack={() => setView("welcome")}
        />
      )}
    </WorkspaceShell>
  );
}

export default App;
