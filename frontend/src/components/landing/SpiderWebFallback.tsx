export function SpiderWebFallback({ reason }: { reason?: string }) {
  return (
    <div
      className="relative flex h-full w-full items-center justify-center overflow-hidden"
      role="img"
      aria-label="ThreatWeave interconnected threat web visual"
    >
      <div
        className="pointer-events-none absolute inset-0 opacity-60"
        style={{
          background:
            "radial-gradient(circle at 55% 48%, rgba(34,211,238,0.16), rgba(59,130,246,0.08) 40%, transparent 72%)",
        }}
      />
      <svg
        viewBox="0 0 520 520"
        className="h-full max-h-[500px] w-full max-w-[500px]"
        aria-hidden="true"
      >
        <defs>
          <radialGradient id="twWebGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#20C9E8" stopOpacity="0.35" />
            <stop offset="55%" stopColor="#3478F6" stopOpacity="0.14" />
            <stop offset="100%" stopColor="#080E1B" stopOpacity="0" />
          </radialGradient>
        </defs>
        <circle cx="260" cy="260" r="240" fill="url(#twWebGlow)" />
        {[65, 115, 165, 215].map((radius) => {
          const pts = Array.from({ length: 12 }, (_, idx) => {
            const angle = (idx / 12) * Math.PI * 2;
            return `${260 + Math.cos(angle) * radius},${260 + Math.sin(angle) * radius}`;
          }).join(" ");
          return (
            <polygon
              key={radius}
              points={pts}
              fill="none"
              stroke="rgba(34, 211, 238, 0.24)"
              strokeWidth="1"
            />
          );
        })}
        {Array.from({ length: 12 }, (_, idx) => {
          const angle = (idx / 12) * Math.PI * 2;
          const x2 = 260 + Math.cos(angle) * 230;
          const y2 = 260 + Math.sin(angle) * 230;
          return (
            <line
              key={idx}
              x1="260"
              y1="260"
              x2={x2}
              y2={y2}
              stroke="rgba(59, 130, 246, 0.28)"
              strokeWidth="1"
            />
          );
        })}
        {[
          { cx: 260, cy: 260, r: 10, fill: "#20C9E8" },
          { cx: 375, cy: 260, r: 5, fill: "#20C9E8" },
          { cx: 162, cy: 190, r: 5, fill: "#EF5365" },
          { cx: 320, cy: 360, r: 5, fill: "#3478F6" },
          { cx: 205, cy: 360, r: 5, fill: "#20C9E8" },
          { cx: 345, cy: 145, r: 5, fill: "#EF5365" },
        ].map((node, index) => (
          <circle key={index} cx={node.cx} cy={node.cy} r={node.r} fill={node.fill} />
        ))}
      </svg>
      {reason && (
        <span className="sr-only">{reason}</span>
      )}
    </div>
  );
}
