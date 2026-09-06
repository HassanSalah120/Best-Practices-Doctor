import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle, RefreshCw, RotateCcw } from "lucide-react";

interface ErrorBoundaryProps {
    children: ReactNode;
    fallback?: ReactNode;
}

interface ErrorBoundaryState {
    hasError: boolean;
    error: Error | null;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
    constructor(props: ErrorBoundaryProps) {
        super(props);
        this.state = { hasError: false, error: null };
    }

    static getDerivedStateFromError(error: Error): ErrorBoundaryState {
        return { hasError: true, error };
    }

    componentDidCatch(error: Error, info: ErrorInfo) {
        console.error("[ErrorBoundary]", error, info.componentStack);
    }

    render() {
        if (this.state.hasError) {
            if (this.props.fallback) {
                return this.props.fallback;
            }
            return (
                <div className="flex min-h-screen items-center justify-center bg-slate-950 p-8" role="alert">
                    <div className="max-w-md rounded-xl border border-red-400/30 bg-red-400/10 p-6 text-center">
                        <AlertTriangle className="mx-auto mb-3 h-9 w-9 text-red-200" aria-hidden="true" />
                        <h2 className="mb-2 text-lg font-semibold text-red-100">Something went wrong</h2>
                        <p className="mb-4 text-sm text-red-100/70">
                            The current screen could not be rendered. You can retry it without losing the application
                            session, or reload if the problem continues.
                        </p>
                        {this.state.error?.message ? (
                            <details className="mb-4 rounded-md border border-red-400/20 bg-black/20 p-3 text-left text-xs text-red-100/70">
                                <summary className="cursor-pointer font-medium text-red-100/85">Technical details</summary>
                                <div className="mt-2 break-words font-mono">{this.state.error.message}</div>
                            </details>
                        ) : null}
                        <div className="flex flex-wrap justify-center gap-2">
                            <button
                                type="button"
                                onClick={() => this.setState({ hasError: false, error: null })}
                                className="inline-flex items-center rounded-md border border-red-400/30 bg-red-500/20 px-4 py-2 text-sm text-red-100 hover:bg-red-500/30"
                            >
                                <RefreshCw className="mr-2 h-4 w-4" />
                                Try again
                            </button>
                            <button
                                type="button"
                                onClick={() => window.location.reload()}
                                className="inline-flex items-center rounded-md border border-white/15 bg-white/5 px-4 py-2 text-sm text-red-100 hover:bg-white/10"
                            >
                                <RotateCcw className="mr-2 h-4 w-4" />
                                Reload application
                            </button>
                        </div>
                    </div>
                </div>
            );
        }
        return this.props.children;
    }
}
