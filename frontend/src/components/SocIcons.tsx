interface IconProps {
  className?: string;
}

export function AlertsIcon({ className = "h-4 w-4" }: IconProps) {
  return (
    <svg viewBox="0 0 20 20" fill="none" className={className} aria-hidden="true">
      <path
        d="M10 2.5L2.5 16.5h15L10 2.5z"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <path d="M10 8v3.75" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
      <circle cx="10" cy="14" r="0.85" fill="currentColor" />
    </svg>
  );
}

export function InvestigationsIcon({ className = "h-4 w-4" }: IconProps) {
  return (
    <svg viewBox="0 0 20 20" fill="none" className={className} aria-hidden="true">
      <circle cx="9" cy="9" r="5.5" stroke="currentColor" strokeWidth="1.5" />
      <path d="M13.2 13.2L17 17" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
      <circle cx="9" cy="9" r="2" stroke="currentColor" strokeWidth="1.2" opacity="0.7" />
    </svg>
  );
}

export function IncidentsIcon({ className = "h-4 w-4" }: IconProps) {
  return (
    <svg viewBox="0 0 20 20" fill="none" className={className} aria-hidden="true">
      <circle cx="10" cy="10" r="2.25" stroke="currentColor" strokeWidth="1.5" />
      <circle cx="4" cy="4.5" r="1.5" stroke="currentColor" strokeWidth="1.4" />
      <circle cx="16" cy="4.5" r="1.5" stroke="currentColor" strokeWidth="1.4" />
      <circle cx="4" cy="15.5" r="1.5" stroke="currentColor" strokeWidth="1.4" />
      <circle cx="16" cy="15.5" r="1.5" stroke="currentColor" strokeWidth="1.4" />
      <path
        d="M5.2 5.7l3.2 2.9M14.8 5.7l-3.2 2.9M5.2 14.3l3.2-2.9M14.8 14.3l-3.2-2.9"
        stroke="currentColor"
        strokeWidth="1.3"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function TeamIcon({ className = "h-4 w-4" }: IconProps) {
  return (
    <svg viewBox="0 0 20 20" fill="none" className={className} aria-hidden="true">
      <circle cx="7.5" cy="7" r="2.75" stroke="currentColor" strokeWidth="1.5" />
      <path
        d="M2.75 16.25c0-2.3 2.15-4 4.75-4s4.75 1.7 4.75 4"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
      <circle cx="14" cy="8" r="2" stroke="currentColor" strokeWidth="1.4" />
      <path
        d="M13.75 12.25c1.85.2 3.5 1.45 3.5 3.5"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function RefreshIcon({ className = "h-4 w-4" }: IconProps) {
  return (
    <svg viewBox="0 0 20 20" fill="none" className={className} aria-hidden="true">
      <path
        d="M16 10a6 6 0 11-1.76-4.24"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
      <path
        d="M16 3.5v3.25h-3.25"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function SignOutIcon({ className = "h-4 w-4" }: IconProps) {
  return (
    <svg viewBox="0 0 20 20" fill="none" className={className} aria-hidden="true">
      <path
        d="M7.5 16.5H4.75A1.75 1.75 0 013 14.75v-9.5A1.75 1.75 0 014.75 3.5H7.5"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
      <path
        d="M12.5 13.5L16.5 10l-4-3.5M16.25 10H7.5"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
