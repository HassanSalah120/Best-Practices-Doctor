import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";

import { ProgressScreen } from "@/screens/ProgressScreen";
import { ScanStatus, type ScanJob } from "@/types/api";

const subscribeToJobMock = vi.fn();
const getJobMock = vi.fn();
const cancelScanMock = vi.fn();

vi.mock("@/lib/api", () => ({
  ApiClient: {
    subscribeToJob: (...args: unknown[]) => subscribeToJobMock(...args),
    getJob: (...args: unknown[]) => getJobMock(...args),
    cancelScan: (...args: unknown[]) => cancelScanMock(...args),
  },
}));

const runningJob: ScanJob = {
  id: "job-1",
  status: ScanStatus.RUNNING,
  progress: 25,
  current_phase: "parse",
  files_processed: 4,
  files_total: 20,
};

describe("ProgressScreen", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("shows initial connection failures instead of leaving an unexplained spinner", async () => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => undefined);
    subscribeToJobMock.mockRejectedValue(new Error("stream unavailable"));
    getJobMock.mockRejectedValue(new Error("job unavailable"));

    render(<ProgressScreen jobId="missing-job" onComplete={vi.fn()} onCancel={vi.fn()} />);

    expect(await screen.findByText(/failed to subscribe to scan progress/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /back to start/i })).toBeInTheDocument();
    expect(screen.getByText(/status polling is still active/i)).toBeInTheDocument();
    consoleError.mockRestore();
  });

  it("makes cancellation idempotent in the UI", async () => {
    subscribeToJobMock.mockImplementation(
      async (_id: string, onUpdate: (job: ScanJob) => void) => {
        onUpdate(runningJob);
        return vi.fn();
      },
    );
    getJobMock.mockResolvedValue(runningJob);
    cancelScanMock.mockResolvedValue({ status: "cancelling" });

    render(<ProgressScreen jobId="job-1" onComplete={vi.fn()} onCancel={vi.fn()} />);

    const cancel = await screen.findByRole("button", { name: /cancel analysis/i });
    await userEvent.click(cancel);

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /cancellation requested/i })).toBeDisabled();
    });
    expect(cancelScanMock).toHaveBeenCalledTimes(1);
  });

  it("labels rule progress as rules and exposes the active rule heartbeat", async () => {
    const analyzingJob: ScanJob = {
      ...runningJob,
      progress: 58,
      current_phase: "analyzing",
      current_file: "Rule 40/311 | idor-risk-missing-ownership-check | 12s | 4 active",
      files_processed: 40,
      files_total: 311,
    };
    subscribeToJobMock.mockImplementation(
      async (_id: string, onUpdate: (job: ScanJob) => void) => {
        onUpdate(analyzingJob);
        return vi.fn();
      },
    );
    getJobMock.mockResolvedValue(analyzingJob);

    render(<ProgressScreen jobId="job-1" onComplete={vi.fn()} onCancel={vi.fn()} />);

    expect(await screen.findByText("Rules completed")).toBeInTheDocument();
    expect(screen.getByText("Rules expected")).toBeInTheDocument();
    expect(screen.getByText("Current rule")).toBeInTheDocument();
    expect(screen.getByText(/idor-risk-missing-ownership-check/)).toBeInTheDocument();
  });
});
