import React from "react";

type Props = { children: React.ReactNode };
type State = { error: Error | null };

export class ErrorBoundary extends React.Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <div className="flex min-h-[300px] flex-col items-center justify-center gap-4 rounded-[28px] border border-red-100 bg-red-50/50 p-8">
          <div className="text-lg font-semibold text-red-600">CleanFlow UI Error</div>
          <div className="max-w-md text-center text-sm text-red-400">{this.state.error.message}</div>
          <button
            onClick={() => this.setState({ error: null })}
            className="rounded-xl bg-slate-900 px-6 py-2 text-sm text-white hover:bg-slate-800"
          >
            Retry
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
