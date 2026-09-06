import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";

import { ErrorBoundary } from "@/components/ErrorBoundary";

describe("ErrorBoundary", () => {
  it("can remount the app subtree without forcing a full reload", async () => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => undefined);
    let shouldThrow = true;

    function UnstableScreen() {
      if (shouldThrow) {
        throw new Error("render failed");
      }
      return <div>Recovered screen</div>;
    }

    render(
      <ErrorBoundary>
        <UnstableScreen />
      </ErrorBoundary>,
    );

    expect(screen.getByRole("heading", { name: /something went wrong/i })).toBeInTheDocument();
    shouldThrow = false;
    await userEvent.click(screen.getByRole("button", { name: /try again/i }));
    expect(screen.getByText("Recovered screen")).toBeInTheDocument();

    consoleError.mockRestore();
  });
});
