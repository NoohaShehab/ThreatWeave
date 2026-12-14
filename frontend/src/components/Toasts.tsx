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
    <div className="pointer-events-none fixed bottom-4 right-4 z-50 flex w-80 flex-col gap-2">
      {toasts.map((toast) => (
        <div
          key={toast.id}
          role="status"
          className="pointer-events-auto soc-card border-line-strong p-3 shadow-lg shadow-black/30"
        >
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <p className="flex items-center gap-2 text-sm font-semibold text-ink">
                {toast.title}
                <span className="rounded-full bg-accent/15 px-2 py-0.5 text-[11px] font-semibold text-accent">
                  ×{toast.count}
                </span>
              </p>
              <p className="mt-1 break-words text-xs text-ink-muted">
                {toast.detail}
              </p>
            </div>
            <button
              type="button"
              aria-label="Dismiss notification"
              onClick={() => dismissToast(toast.id)}
              className="rounded-md px-1.5 text-ink-muted transition-colors hover:text-ink"
            >
              ×
            </button>
          </div>
        </div>
      ))}
    </div>
  );
}
