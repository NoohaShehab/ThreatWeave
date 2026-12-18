import { useEffect, useState, type ReactNode } from "react";

export interface ExpandControlProps {
  /** Monotonically incremented when the user triggers Expand All / Collapse All. */
  expandEpoch?: number;
  /** Target state applied whenever expandEpoch changes. */
  expandAllTarget?: boolean;
}

interface TechnicalDetailsDrawerProps extends ExpandControlProps {
  title?: string;
  badgeText?: string;
  children: ReactNode;
  className?: string;
}

export function TechnicalDetailsDrawer({
  title = "View Technical Details",
  badgeText,
  children,
  expandEpoch = 0,
  expandAllTarget = false,
  className = "",
}: TechnicalDetailsDrawerProps) {
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (expandEpoch > 0) {
      setOpen(expandAllTarget);
    }
  }, [expandEpoch, expandAllTarget]);

  return (
    <div
      className={`rounded-xl border border-line/80 bg-surface-sidebar/40 ${className}`}
    >
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        aria-expanded={open}
        className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs font-medium text-ink-muted transition-colors hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent"
      >
        <span className="flex items-center gap-2">
          <span className="text-[10px] text-accent" aria-hidden="true">
            {open ? "▾" : "▸"}
          </span>
          <span>{open ? "Hide Technical Details" : title}</span>
          {badgeText && (
            <span className="rounded-full border border-line-strong bg-surface px-2 py-0.5 font-mono text-[10px] text-ink-muted">
              {badgeText}
            </span>
          )}
        </span>
        <span className="text-[11px] text-accent">
          {open ? "Collapse" : "Expand"}
        </span>
      </button>
      {open && (
        <div className="soc-panel-enter border-t border-line/70 px-3.5 py-3">
          {children}
        </div>
      )}
    </div>
  );
}
