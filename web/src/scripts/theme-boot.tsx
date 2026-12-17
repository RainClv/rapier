/**
 * Boot script that reads the theme mode preference from cookies or
 * localStorage based on the configured persistence mode.
 *
 * Layout/typography preferences no longer have a settings UI: their entries are
 * always written from PREFERENCE_DEFAULTS and historical persisted values are
 * ignored, so an old cookie cannot pin the console to a layout the user can no
 * longer reset.
 *
 * Runs early in <head> to apply the correct data attributes before hydration,
 * preventing layout or theme flicker and keeping RootLayout fully static.
 */
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { THEME_PRESET_VALUES } from "@/lib/preferences/theme";

export function ThemeBootScript() {
  const defaults = JSON.stringify({
    theme_mode: PREFERENCE_DEFAULTS.theme_mode,
    theme_preset: PREFERENCE_DEFAULTS.theme_preset,
    font: PREFERENCE_DEFAULTS.font,
    content_layout: PREFERENCE_DEFAULTS.content_layout,
    navbar_style: PREFERENCE_DEFAULTS.navbar_style,
    sidebar_variant: PREFERENCE_DEFAULTS.sidebar_variant,
    sidebar_collapsible: PREFERENCE_DEFAULTS.sidebar_collapsible,
  });

  // 预设白名单进 boot 脚本：只接受已注册的两套，脏 cookie 回落默认值。
  const presetValues = JSON.stringify(THEME_PRESET_VALUES);

  const code = `
    (function () {
      try {
        var root = document.documentElement;
        var DEFAULTS = ${defaults};
        var PRESET_VALUES = ${presetValues};

        function readCookie(name) {
          var match = document.cookie.split("; ").find(function(c) {
            return c.startsWith(name + "=");
          });
          return match ? decodeURIComponent(match.split("=")[1]) : null;
        }

        // 两个平台各自持有主题：审计路由（/codeaudit*）读 codeaudit 键，其余读 pentest 键。
        // 认证页按登录前选定的工作模式归属平台，与 platform-theme.ts 的口径一致。
        var path = (location.pathname || "/").replace(/\\/+$/, "") || "/";
        var isAudit = path === "/codeaudit" || path.indexOf("/codeaudit/") === 0;
        if (!isAudit) {
          var isAuth = ["/login", "/select-mode", "/setup", "/change-password", "/profile"].some(function (a) {
            return path === a || path.indexOf(a + "/") === 0;
          });
          if (isAuth) {
            try {
              isAudit = window.localStorage.getItem("rapier.work-mode") === "codeaudit";
            } catch (e) {}
          }
        }
        var platform = isAudit ? "codeaudit" : "pentest";
        var modeKey = "theme_mode_" + platform;
        var presetKey = "theme_preset_" + platform;

        var rawMode = readCookie(modeKey);
        if (!rawMode) rawMode = readCookie("theme_mode") || DEFAULTS.theme_mode;
        // 主题预设按平台独立保存；首次访问迁移旧的无平台键，之后两边互不影响。
        // 只接受已注册的白名单值，脏 cookie / 旧版本残留回落默认值。
        var rawPreset = readCookie(presetKey);
        if (!rawPreset) rawPreset = readCookie("theme_preset") || DEFAULTS.theme_preset;
        var preset = PRESET_VALUES.indexOf(rawPreset) !== -1 ? rawPreset : DEFAULTS.theme_preset;
        // 把平台 scoped 值写回 cookie，保证之后切换平台时各读各的。
        try {
          var exp = new Date(Date.now() + 365 * 864e5).toUTCString();
          document.cookie = modeKey + "=" + encodeURIComponent(rawMode) + "; expires=" + exp + "; path=/";
          document.cookie = presetKey + "=" + encodeURIComponent(preset) + "; expires=" + exp + "; path=/";
        } catch (e) {}
        // 布局类偏好已移除 UI 入口：一律写默认值并忽略历史持久化。
        var font = DEFAULTS.font;
        var contentLayout = DEFAULTS.content_layout;
        var navbarStyle = DEFAULTS.navbar_style;
        var sidebarVariant = DEFAULTS.sidebar_variant;
        var sidebarCollapsible = DEFAULTS.sidebar_collapsible;

        var isValidMode = rawMode === "dark" || rawMode === "light" || rawMode === "system";
        var mode = isValidMode ? rawMode : DEFAULTS.theme_mode;
        var resolvedMode =
          mode === "system" && window.matchMedia
            ? (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light")
            : mode;

        root.classList.toggle("dark", resolvedMode === "dark");
        root.setAttribute("data-theme-mode", mode);
        root.setAttribute("data-theme-preset", preset);
        root.setAttribute("data-font", font);
        root.setAttribute("data-content-layout", contentLayout);
        root.setAttribute("data-navbar-style", navbarStyle);
        root.setAttribute("data-sidebar-variant", sidebarVariant);
        root.setAttribute("data-sidebar-collapsible", sidebarCollapsible);

        root.style.colorScheme = resolvedMode === "dark" ? "dark" : "light";

      } catch (e) {
        console.warn("ThemeBootScript error:", e);
      }
    })();
  `;

  /* biome-ignore lint/security/noDangerouslySetInnerHtml: required for pre-hydration boot script */
  return <script dangerouslySetInnerHTML={{ __html: code }} />;
}
