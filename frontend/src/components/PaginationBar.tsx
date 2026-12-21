export interface PaginationBarProps {
  page: number;
  pageSize: number;
  totalPages: number;
  totalItems: number;
  itemCount: number;
  loading?: boolean;
  pageSizeOptions?: number[];
  onPageChange: (nextPage: number) => void;
  onPageSizeChange?: (nextSize: number) => void;
  ariaLabel?: string;
}

const DEFAULT_PAGE_SIZE_OPTIONS = [10, 20, 50, 100];

function buildPageSequence(current: number, total: number): Array<number | "ellipsis"> {
  if (total <= 7) {
    return Array.from({ length: total }, (_, index) => index + 1);
  }
  const pages: Array<number | "ellipsis"> = [1];
  const windowStart = Math.max(2, current - 1);
  const windowEnd = Math.min(total - 1, current + 1);

  if (windowStart > 2) {
    pages.push("ellipsis");
  }
  for (let p = windowStart; p <= windowEnd; p += 1) {
    pages.push(p);
  }
  if (windowEnd < total - 1) {
    pages.push("ellipsis");
  }
  pages.push(total);
  return pages;
}

export function PaginationBar({
  page,
  pageSize,
  totalPages,
  totalItems,
  itemCount,
  loading = false,
  pageSizeOptions = DEFAULT_PAGE_SIZE_OPTIONS,
  onPageChange,
  onPageSizeChange,
  ariaLabel = "Pagination",
}: PaginationBarProps) {
  const safeTotalPages = Math.max(totalPages, 1);
  const safePage = Math.min(Math.max(page, 1), safeTotalPages);
  const rangeStart = totalItems === 0 || itemCount === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const rangeEnd = totalItems === 0 || itemCount === 0 ? 0 : Math.min(rangeStart + itemCount - 1, totalItems);
  const sequence = buildPageSequence(safePage, safeTotalPages);
  const sizeOptions = pageSizeOptions.includes(pageSize)
    ? pageSizeOptions
    : [...pageSizeOptions, pageSize].sort((a, b) => a - b);

  return (
    <nav
      aria-label={ariaLabel}
      className="flex flex-wrap items-center justify-between gap-3 border-t border-line bg-surface-sidebar/40 px-4 py-3 md:px-5"
    >
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-xs tabular-nums text-ink-muted">
          {totalItems > 0
            ? `Showing ${rangeStart}–${rangeEnd} of ${totalItems}`
            : "Showing 0 of 0"}
        </span>
        {onPageSizeChange && (
          <label className="flex items-center gap-1.5 text-xs text-ink-muted">
            <span>Rows</span>
            <select
              className="soc-input h-7 w-auto min-w-[4.25rem] px-2 py-0 text-xs tabular-nums"
              value={pageSize}
              disabled={loading}
              onChange={(event) => onPageSizeChange(Number(event.target.value))}
            >
              {sizeOptions.map((option) => (
                <option key={option} value={option}>
                  {option}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          className="soc-button soc-button-ghost px-3 py-1.5 text-xs"
          onClick={() => onPageChange(safePage - 1)}
          disabled={safePage <= 1 || loading}
        >
          Previous
        </button>

        <div className="hidden items-center gap-1 sm:flex">
          {sequence.map((entry, index) =>
            entry === "ellipsis" ? (
              <span
                key={`ellipsis-${index}`}
                className="px-1.5 text-xs text-ink-muted"
                aria-hidden="true"
              >
                …
              </span>
            ) : (
              <button
                key={entry}
                type="button"
                aria-current={entry === safePage ? "page" : undefined}
                aria-label={`Page ${entry}`}
                disabled={loading || entry === safePage}
                onClick={() => onPageChange(entry)}
                className={`min-w-[2rem] rounded-lg border px-2 py-1 text-xs font-medium tabular-nums transition ${
                  entry === safePage
                    ? "border-accent/60 bg-accent/15 text-accent"
                    : "border-line bg-surface-elevated/40 text-ink-muted hover:border-line-strong hover:text-white disabled:opacity-50"
                }`}
              >
                {entry}
              </button>
            ),
          )}
        </div>

        <span className="px-1 text-xs tabular-nums text-ink-muted sm:hidden">
          {safePage} / {safeTotalPages}
        </span>

        <button
          type="button"
          className="soc-button soc-button-ghost px-3 py-1.5 text-xs"
          onClick={() => onPageChange(safePage + 1)}
          disabled={safePage >= safeTotalPages || loading}
        >
          Next
        </button>
      </div>
    </nav>
  );
}
