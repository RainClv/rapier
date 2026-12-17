"use client";

import { CheckIcon, MonitorIcon, MoonIcon, PaletteIcon, SunIcon } from "lucide-react";

import { SettingsCard, SettingsSection } from "@/components/settings-kit";
import { Button } from "@/components/ui/button";
import {
  PLATFORM_LABELS,
  type Platform,
  writePlatformThemeMode,
  writePlatformThemePreset,
} from "@/lib/preferences/platform-theme";
import { THEME_MODE_OPTIONS, THEME_PRESET_OPTIONS, type ThemeMode, type ThemePreset } from "@/lib/preferences/theme";
import { cn } from "@/lib/utils";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

/** 6 套主题的展示元数据（名称 / 英文 / 场景说明），与 THEME_PRESET_OPTIONS 同源。 */
const PRESET_META: Record<ThemePreset, { en: string; desc: string; scene: string }> = {
  "cyber-neon": {
    en: "Cyber Neon",
    desc: "青蓝主色 + 品红辅色，赛博霓虹风格",
    scene: "默认 · 历史品牌色",
  },
  "emerald-neon": {
    en: "Emerald",
    desc: "翡翠青绿主色，克制专业，长时盯屏低疲劳",
    scene: "作战值守",
  },
  "amber-neon": {
    en: "Molten",
    desc: "暖琥珀主色，降低冷硬感，突出告警与审批",
    scene: "告警 / 审批",
  },
  "violet-neon": {
    en: "Nebula",
    desc: "紫罗兰主色，多智能体与图谱场景的身份色",
    scene: "Agent 编排",
  },
  "steel-neon": {
    en: "Steel",
    desc: "企业蓝主色，偏冷偏正式",
    scene: "演示 / 汇报",
  },
  "contrast-neon": {
    en: "Contrast",
    desc: "近黑底 + 纯白字 + 荧光强调，最高清晰度",
    scene: "无障碍 / 强光",
  },
};

const MODE_META: Record<ThemeMode, { label: string; desc: string; icon: typeof SunIcon }> = {
  light: { label: "浅色", desc: "明亮背景，适合白天与投影", icon: SunIcon },
  dark: { label: "深色", desc: "深空背景，长时间盯屏", icon: MoonIcon },
  system: { label: "跟随系统", desc: "随操作系统外观自动切换", icon: MonitorIcon },
};

const MODES: ThemeMode[] = ["light", "dark", "system"];

/**
 * 系统配置 · 外观与主题。
 *
 * 配色与明暗模式从「头像菜单 → 外观」提升为系统配置里的正式分区，
 * 与其余配置同构（SettingsSection + SettingsCard）。选择即时生效并写 cookie，
 * 与侧栏色点、头像菜单共用同一份 preferences store，三处联动。
 */
export function AppearanceSettings({ platform = "pentest" }: { platform?: Platform }) {
  const themeMode = usePreferencesStore((s) => s.themeMode);
  const setThemeMode = usePreferencesStore((s) => s.setThemeMode);
  const themePreset = usePreferencesStore((s) => s.themePreset);
  const setThemePreset = usePreferencesStore((s) => s.setThemePreset);
  const platformLabel = PLATFORM_LABELS[platform];

  function chooseMode(mode: ThemeMode) {
    if (mode === themeMode) return;
    setThemeMode(mode);
    writePlatformThemeMode(platform, mode);
  }

  function choosePreset(preset: ThemePreset) {
    if (preset === themePreset) return;
    setThemePreset(preset);
    writePlatformThemePreset(platform, preset);
  }

  return (
    <SettingsSection
      id="appearance"
      title="外观与主题"
      description={`${platformLabel}平台独立主题 · 明暗模式 · 主题风格 · 即时生效`}
      stack
    >
      <SettingsCard
        icon={SunIcon}
        title="明暗模式"
        summary="界面底色与文字明暗。选择后立即生效，并记在本机偏好里。"
        status={{ text: MODE_META[themeMode].label, tone: themeMode === "system" ? "off" : "on" }}
        effective="即时生效"
      >
        <fieldset aria-label="明暗模式" className="m-0 grid grid-cols-1 gap-2 border-0 p-0 sm:grid-cols-3">
          {MODES.map((mode) => {
            const meta = MODE_META[mode];
            const Icon = meta.icon;
            const active = mode === themeMode;
            return (
              <button
                key={mode}
                type="button"
                aria-pressed={active}
                onClick={() => chooseMode(mode)}
                className={cn(
                  "flex items-start gap-2.5 rounded-lg border p-3 text-left transition-colors",
                  active
                    ? "border-primary/60 bg-primary/8 ring-primary/20 ring-1"
                    : "border-border hover:border-primary/40 hover:bg-muted/40",
                )}
              >
                <span
                  className={cn(
                    "mt-0.5 grid size-7 shrink-0 place-items-center rounded-md",
                    active ? "bg-primary/15 text-primary" : "bg-muted text-muted-foreground",
                  )}
                >
                  <Icon className="size-4" />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-1.5 text-sm font-medium">
                    {meta.label}
                    {active && <CheckIcon className="text-primary size-3.5" />}
                  </span>
                  <span className="text-muted-foreground mt-0.5 block text-[12px] leading-snug">{meta.desc}</span>
                </span>
              </button>
            );
          })}
        </fieldset>
      </SettingsCard>

      <SettingsCard
        icon={PaletteIcon}
        title="主题风格"
        summary="6 套配色身份，共用同一套布局几何；只换颜色令牌，切换不产生位移。"
        status={{ text: THEME_PRESET_OPTIONS.find((p) => p.value === themePreset)?.label ?? "", tone: "on" }}
        effective="即时生效"
      >
        <fieldset
          aria-label="主题风格"
          className="m-0 grid grid-cols-1 gap-2 border-0 p-0 sm:grid-cols-2 lg:grid-cols-3"
        >
          {THEME_PRESET_OPTIONS.map((p) => {
            const meta = PRESET_META[p.value];
            const active = p.value === themePreset;
            return (
              <button
                key={p.value}
                type="button"
                aria-pressed={active}
                onClick={() => choosePreset(p.value)}
                className={cn(
                  "group relative flex flex-col gap-2 rounded-lg border p-3 text-left transition-colors",
                  active
                    ? "border-primary/60 bg-primary/8 ring-primary/20 ring-1"
                    : "border-border hover:border-primary/40 hover:bg-muted/40",
                )}
              >
                <span className="flex items-center gap-2">
                  <span
                    className="size-4 shrink-0 rounded-full ring-1 ring-foreground/20"
                    style={{ background: p.primary.dark }}
                    aria-hidden
                  />
                  <span className="text-sm font-medium">{p.label}</span>
                  <span className="text-muted-foreground font-mono text-[12px]">{meta.en}</span>
                  {active && <CheckIcon className="text-primary ml-auto size-4 shrink-0" />}
                </span>
                <span className="text-muted-foreground text-[12px] leading-relaxed">{meta.desc}</span>
                <span className="text-muted-foreground/80 font-mono text-[12px]">{meta.scene}</span>
              </button>
            );
          })}
        </fieldset>
        <p className="text-muted-foreground mt-3 flex flex-wrap items-center gap-1.5 text-[12px]">
          仅作用于{platformLabel}平台，保存在本机 cookie，换设备或清除站点数据会回到默认；
          <Button
            type="button"
            variant="link"
            size="sm"
            className="h-auto p-0 text-[12px]"
            onClick={() => {
              setThemeMode("dark");
              writePlatformThemeMode(platform, "dark");
              setThemePreset("cyber-neon");
              writePlatformThemePreset(platform, "cyber-neon");
            }}
          >
            恢复默认（深色 · 赛博霓虹）
          </Button>
        </p>
      </SettingsCard>
    </SettingsSection>
  );
}

/** 供设置页复用：设置分组元数据（id/label/icon 由页面传入）。 */
export const APPEARANCE_TAB_ID = "appearance";
export const APPEARANCE_THEME_MODE_OPTIONS = THEME_MODE_OPTIONS;
