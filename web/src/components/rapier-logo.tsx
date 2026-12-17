// language: TypeScript React, file: components/rapier-logo.tsx, target: Next.js static export
// Theme-aware RAPIER mark. Keeps the real hexagon + diamond + rapier silhouette,
// but drives every colour from --logo-* tokens so it tracks the active preset
// (all six: cyber / emerald / amber / violet / steel / contrast) and light/dark
// mode without any <img> colour swap.

import { type CSSProperties, useId } from "react";

type LogoVariant = "mark" | "full" | "wordmark";

interface RapierLogoProps {
  /** mark: symbol only · full: symbol + wordmark · wordmark: symbol above wordmark */
  variant?: LogoVariant;
  /** pixel size of the symbol (width = height for mark; symbol height for others) */
  size?: number;
  className?: string;
  /** accessible label; pass "" for decorative use when a nearby wordmark already names it */
  label?: string;
  style?: CSSProperties;
  /** onDark: 固定高对比亮色描边，用于深色承托块内（不随主题变量变浅） */
  tone?: "auto" | "onDark";
}

const GRADIENT_LIGHT = "--logo-blade-light";
const GRADIENT_MID = "--logo-blade-mid";
const GRADIENT_DEEP = "--logo-blade-deep";

// 深色承托块里的固定亮色：青→蓝→紫，任何时候都与深灰底保持高对比。
const ON_DARK = {
  light: "#5ff0ff",
  mid: "#7cb0ff",
  deep: "#d08cff",
  pommel: "#ff7ad0",
};

/**
 * Shared symbol. Uses a unique gradient id per instance so multiple logos on
 * one page never collide. Colours come from CSS vars with a cyber fallback,
 * so it still renders correctly before the preset CSS loads (first paint).
 */
function Mark({ id, size, onDark }: { id: string; size: number; onDark: boolean }) {
  const edge = `url(#${id}-edge)`;
  const blade = `url(#${id}-blade)`;
  const c = (token: string, fallback: string) => (onDark ? fallback : `var(${token}, ${fallback})`);
  // Lowercase color helpers — pure string resolvers, never rendered as components.
  const light = (fb: string) => c(GRADIENT_LIGHT, fb);
  const mid = (fb: string) => c(GRADIENT_MID, fb);
  const deep = (fb: string) => c(GRADIENT_DEEP, fb);
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 512 512"
      fill="none"
      aria-hidden="true"
      focusable="false"
      style={{ display: "block", flexShrink: 0 }}
    >
      <defs>
        <linearGradient id={`${id}-edge`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor={light(onDark ? ON_DARK.light : "#22e3ff")} />
          <stop offset="0.55" stopColor={mid(onDark ? ON_DARK.mid : "#4d8bff")} />
          <stop offset="1" stopColor={deep(onDark ? ON_DARK.deep : "#b14dff")} />
        </linearGradient>
        <linearGradient id={`${id}-blade`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor={light(onDark ? ON_DARK.light : "#ffffff")} />
          <stop offset="0.4" stopColor={mid(onDark ? ON_DARK.mid : "#22e3ff")} />
          <stop offset="1" stopColor={deep(onDark ? ON_DARK.deep : "#4d8bff")} />
        </linearGradient>
      </defs>

      {/* outer hexagon frame */}
      <path
        d="M256 58 L427 157 L427 355 L256 454 L85 355 L85 157 Z"
        stroke={edge}
        strokeWidth={14}
        strokeLinejoin="round"
      />
      {/* inner hairline frame */}
      <path
        d="M256 96 L395 176 L395 336 L256 416 L117 336 L117 176 Z"
        stroke={light("#22e3ff")}
        strokeWidth={2}
        strokeLinejoin="round"
        opacity={0.28}
      />
      {/* diamond core */}
      <path
        d="M256 150 L346 256 L256 362 L166 256 Z"
        fill={mid("#22e3ff")}
        fillOpacity={0.06}
        stroke={edge}
        strokeWidth={4.5}
        strokeLinejoin="round"
      />
      {/* rapier: blade, crossguard, grip, pommel — no blur, stays crisp at small sizes */}
      <path d="M256 186 L275 286 L256 275 L237 286 Z" fill={blade} />
      <path d="M216 294 H296" stroke={mid(onDark ? ON_DARK.mid : "#2fa8f5")} strokeWidth={12} strokeLinecap="round" />
      <path d="M256 294 V320" stroke={mid(onDark ? ON_DARK.mid : "#2fa8f5")} strokeWidth={11} strokeLinecap="round" />
      <circle cx="256" cy="327" r={8} fill={onDark ? ON_DARK.pommel : "var(--logo-pommel, #ff2d95)"} />
      {/* vertex nodes */}
      <g fill={light("#22e3ff")}>
        <circle cx="256" cy="58" r={6} />
        <circle cx="427" cy="157" r={6} />
        <circle cx="427" cy="355" r={6} />
        <circle cx="256" cy="454" r={6} />
        <circle cx="85" cy="355" r={6} />
        <circle cx="85" cy="157" r={6} />
      </g>
    </svg>
  );
}

/** Theme-aware RAPIER logo. Symbol-only by default (decorative with empty label). */
export function RapierLogo({
  variant = "mark",
  size = 26,
  className,
  label = "",
  style,
  tone = "auto",
}: RapierLogoProps) {
  // useId is SSR-safe: identical on server and client, no hydration mismatch.
  const id = `rapier-logo-${useId().replace(/:/g, "")}`;
  const onDark = tone === "onDark";
  const wordmark = (
    <span
      className="rapier-wordmark"
      style={{
        fontFamily: "var(--font-mono, monospace)",
        fontWeight: 600,
        letterSpacing: "0.28em",
        fontSize: Math.max(11, Math.round(size * 0.5)),
        color: "var(--logo-word, #e8f0f3)",
        whiteSpace: "nowrap",
      }}
    >
      RAPIER
    </span>
  );

  if (variant === "mark") {
    return label ? (
      <span role="img" aria-label={label} className={className} style={style}>
        <Mark id={id} size={size} onDark={onDark} />
      </span>
    ) : (
      <span aria-hidden="true" className={className} style={style}>
        <Mark id={id} size={size} onDark={onDark} />
      </span>
    );
  }

  if (variant === "wordmark") {
    return (
      <span
        role="img"
        aria-label={label || "RAPIER"}
        className={className}
        style={{ display: "inline-flex", flexDirection: "column", alignItems: "center", gap: 8, ...style }}
      >
        <Mark id={id} size={size} onDark={onDark} />
        {wordmark}
      </span>
    );
  }

  // full: symbol + wordmark side by side
  return (
    <span
      role="img"
      aria-label={label || "RAPIER"}
      className={className}
      style={{ display: "inline-flex", alignItems: "center", gap: 10, ...style }}
    >
      <Mark id={id} size={size} onDark={onDark} />
      {wordmark}
    </span>
  );
}

export default RapierLogo;
