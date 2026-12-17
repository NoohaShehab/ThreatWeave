import { useEffect } from "react";

import { useAlertsStore } from "../stores/alerts";

const AUTO_DISMISS_MS = 6_000;

export function Toasts() {
  const toasts = useAlertsStore((state) => state.toasts);
  const dismissToast = useAlertsStore((state) => state.dismissToast);

  useEffect(() => {
    if (toasts.length === 0) return;
    const timers = toasts.map((toast) =>
      window.setTimeout(
        () => dismissToast(toast.id),
        Math.max(1_000, AUTO_DISMISS_MS - (Date.now() - toast.createdAt)),
      ),
    );
    return () => timers.forEach((timer) => window.clearTimeout(timer));
  }, [toasts, dismissToast]);

  if (toasts.length === 0) {
    return null;
  }

  return (
    <div
      className="pointer-events-none fixed right-4 top-4 z-50 flex w-80 max-w-[calc(100vw-2rem)] flex-col gap-2"
      aria-live="polite"
    >
      {toasts.map((toast) => (
        <div
          key={toast.id}
          role="status"
          className="pointer-events-auto soc-card border-line-strong bg-surface-elevated/95 p-3.5 shadow-xl shadow-black/50 backdrop-blur-sm"
        >
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <p className="flex items-center gap-2 text-sm font-semibold text-white">
                <span className="truncate">{toast.title}</span>
                <span className="shrink-0 rounded-full border border-accent/30 bg-accent/15 px-2 py-0.5 font-mono text-[11px] font-semibold tabular-nums text-accent">
                  ×{toast.count}
                </span>
              </p>
              <p className="mt-1 break-words text-xs leading-relaxed text-ink-muted">
                {toast.detail}
              </p>
            </div>
            <button
              type="button"
              aria-label="Dismiss notification"
              onClick={() => dismissToast(toast.id)}
              className="rounded-md px-1.5 py-0.5 text-sm text-ink-muted transition-colors hover:bg-surface-raised hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
            >
              ×
            </button>
          </div>
        </div>
      ))}
    </div>
  );
}
