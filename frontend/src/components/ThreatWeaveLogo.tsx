export function ThreatWeaveLogo({ className = "h-8 w-8" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 36 36"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <polygon
        points="18,2 32,10 32,26 18,34 4,26 4,10"
        stroke="#20C9E8"
        strokeWidth="1.5"
        fill="rgba(8, 14, 27, 0.96)"
      />
      <polygon
        points="18,8 26.5,13 26.5,23 18,28 9.5,23 9.5,13"
        stroke="rgba(52, 120, 246, 0.62)"
        strokeWidth="1.15"
      />
      <line x1="18" y1="2" x2="18" y2="34" stroke="rgba(32, 201, 232, 0.4)" strokeWidth="1" />
      <line x1="4" y1="10" x2="32" y2="26" stroke="rgba(32, 201, 232, 0.4)" strokeWidth="1" />
      <line x1="32" y1="10" x2="4" y2="26" stroke="rgba(32, 201, 232, 0.4)" strokeWidth="1" />
      <circle cx="18" cy="18" r="3.2" fill="#20C9E8" />
      <circle cx="18" cy="18" r="1.2" fill="#080E1B" />
      <circle cx="32" cy="10" r="1.7" fill="#EF5365" />
    </svg>
  );
}

export function ThreatWeaveWordmark({
  className = "text-base font-semibold tracking-tight text-white",
}: {
  className?: string;
}) {
  return (
    <span className={className} translate="no">
      Threat<span className="text-[#20C9E8]">Weave</span>
      <span
        className="ml-0.5 inline-block h-1.5 w-1.5 rounded-full bg-[#EF5365] align-baseline"
        aria-hidden="true"
      />
    </span>
  );
}
