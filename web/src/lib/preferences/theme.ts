export const THEME_MODE_OPTIONS = [
  { label: "浅色", value: "light" },
  { label: "深色", value: "dark" },
  { label: "跟随系统", value: "system" },
] as const;

export const THEME_MODE_VALUES = THEME_MODE_OPTIONS.map((o) => o.value);
export type ThemeMode = (typeof THEME_MODE_VALUES)[number];
export type ResolvedThemeMode = "light" | "dark";

// --- generated:themePresets:start ---

export const THEME_PRESET_OPTIONS = [
  {
    label: "赛博霓虹",
    value: "cyber-neon",
    primary: {
      light: "oklch(0.5 0.18 233)",
      dark: "oklch(0.85 0.16 200)",
    },
  },
  {
    label: "翡翠霓虹",
    value: "emerald-neon",
    primary: {
      light: "oklch(0.515 0.104 166)",
      dark: "oklch(0.822 0.126 170)",
    },
  },
  {
    label: "熔金",
    value: "amber-neon",
    primary: {
      light: "oklch(0.52 0.14 70)",
      dark: "oklch(0.82 0.15 75)",
    },
  },
  {
    label: "星云",
    value: "violet-neon",
    primary: {
      light: "oklch(0.52 0.16 295)",
      dark: "oklch(0.8 0.16 295)",
    },
  },
  {
    label: "冷钢",
    value: "steel-neon",
    primary: {
      light: "oklch(0.5 0.15 250)",
      dark: "oklch(0.8 0.15 250)",
    },
  },
  {
    label: "极限",
    value: "contrast-neon",
    primary: {
      light: "oklch(0.42 0.15 160)",
      dark: "oklch(0.88 0.2 160)",
    },
  },
] as const;

export const THEME_PRESET_VALUES = THEME_PRESET_OPTIONS.map((p) => p.value);

export type ThemePreset = (typeof THEME_PRESET_OPTIONS)[number]["value"];

// --- generated:themePresets:end ---
