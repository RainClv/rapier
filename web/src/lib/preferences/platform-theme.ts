import type { ThemeMode, ThemePreset } from "./theme";

// 与 theme.ts 的白名单保持一致（此处用字面量，便于 node --test 直接跑 TS 源码）。
const THEME_MODE_VALUES: readonly ThemeMode[] = ["light", "dark", "system"];
const THEME_PRESET_VALUES: readonly ThemePreset[] = [
  "cyber-neon",
  "emerald-neon",
  "amber-neon",
  "violet-neon",
  "steel-neon",
  "contrast-neon",
];

/**
 * 平台独立主题：渗透测试（pentest）与代码审计（codeaudit）各自持有明暗模式与主题预设。
 *
 * 两个平台是独立产品面：在渗透侧系统配置里选的主题只作用于渗透侧，
 * 审计侧在它自己的「审计配置 → 外观与主题」里单独选择。cookie 按平台分键
 * （theme_mode_pentest / theme_preset_pentest / theme_mode_codeaudit / …）。
 *
 * 兼容旧键：早期版本把主题写在 theme_mode / theme_preset 两个无平台键上，
 * 首次读取时迁移为当前平台的 scoped cookie，之后两边互不影响。
 */

export type Platform = "pentest" | "codeaudit";

export const PLATFORM_LABELS: Record<Platform, string> = {
  pentest: "渗透测试",
  codeaudit: "代码审计",
};

// 认证页与账号页不属于任一平台，跟随登录前选定/当前记住的平台。
const NEUTRAL_PATHS = ["/login", "/select-mode", "/setup", "/change-password", "/profile"];

function normalizePath(pathname: string): string {
  const p = (pathname || "/").split("?")[0].split("#")[0];
  if (p.length > 1 && p.endsWith("/")) return p.replace(/\/+$/, "");
  return p || "/";
}

/** 路径 → 所属平台。审计路由一律归 codeaudit；认证页跟随登录前选择的工作模式；其余归渗透。 */
export function platformForPath(pathname: string): Platform {
  const p = normalizePath(pathname);
  if (p === "/codeaudit" || p.startsWith("/codeaudit/")) return "codeaudit";
  const isNeutral = NEUTRAL_PATHS.some((a) => p === a || p.startsWith(`${a}/`)) || p === "/404" || p === "/not-found";
  if (isNeutral && typeof window !== "undefined") {
    try {
      if (window.localStorage.getItem("rapier.work-mode") === "codeaudit") return "codeaudit";
    } catch {
      // 隐私模式不可读 localStorage，按默认平台处理。
    }
  }
  return "pentest";
}

export function platformThemeModeKey(platform: Platform): string {
  return `theme_mode_${platform}`;
}

export function platformThemePresetKey(platform: Platform): string {
  return `theme_preset_${platform}`;
}

function readCookie(name: string): string | null {
  if (typeof document === "undefined") return null;
  const match = document.cookie.split("; ").find((row) => row.startsWith(`${name}=`));
  return match ? decodeURIComponent(match.split("=")[1]) : null;
}

function writeCookie(name: string, value: string) {
  if (typeof document === "undefined") return;
  const expires = new Date(Date.now() + 365 * 864e5).toUTCString();
  // biome-ignore lint/suspicious/noDocumentCookie: 静态导出无服务端，主题偏好走客户端 cookie
  document.cookie = `${name}=${encodeURIComponent(value)}; expires=${expires}; path=/`;
}

function validMode(raw: string | null): ThemeMode | null {
  return raw && (THEME_MODE_VALUES as readonly string[]).includes(raw) ? (raw as ThemeMode) : null;
}

function validPreset(raw: string | null): ThemePreset | null {
  return raw && (THEME_PRESET_VALUES as readonly string[]).includes(raw) ? (raw as ThemePreset) : null;
}

/** 读取某平台的主题偏好：scoped cookie 优先，缺失时迁移旧的无平台键，再回落默认值。 */
export function readPlatformTheme(platform: Platform): { mode: ThemeMode; preset: ThemePreset } {
  let mode = validMode(readCookie(platformThemeModeKey(platform)));
  let preset = validPreset(readCookie(platformThemePresetKey(platform)));

  if (!mode) {
    const legacy = validMode(readCookie("theme_mode"));
    mode = legacy ?? "dark";
    writeCookie(platformThemeModeKey(platform), mode);
  }
  if (!preset) {
    const legacy = validPreset(readCookie("theme_preset"));
    preset = legacy ?? "cyber-neon";
    writeCookie(platformThemePresetKey(platform), preset);
  }
  return { mode, preset };
}

export function writePlatformThemeMode(platform: Platform, mode: ThemeMode) {
  writeCookie(platformThemeModeKey(platform), mode);
}

export function writePlatformThemePreset(platform: Platform, preset: ThemePreset) {
  writeCookie(platformThemePresetKey(platform), preset);
}
