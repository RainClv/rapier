/**
 * Script: generate-theme-presets.ts
 *
 * 主题预设生成器：声明 6 套可选 preset（共用几何结构，主色家族不同）。
 * - cyber-neon：赛博霓虹，青蓝主色（历史默认）
 * - emerald-neon：翡翠霓虹，青绿主色（DESIGN-SPEC §四 Accent #61DFB9）
 * 外观菜单可实时切换并持久化到 theme_preset cookie；重跑本脚本只同步
 * 选项元数据，不会重置用户已选的预设。
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const outputPath = path.resolve(__dirname, "../lib/preferences/theme.ts");

const presets = [
  { label: "赛博霓虹", value: "cyber-neon", primary: { light: "oklch(0.5 0.18 233)", dark: "oklch(0.85 0.16 200)" } },
  {
    label: "翡翠霓虹",
    value: "emerald-neon",
    primary: { light: "oklch(0.515 0.104 166)", dark: "oklch(0.822 0.126 170)" },
  },
  { label: "熔金", value: "amber-neon", primary: { light: "oklch(0.52 0.14 70)", dark: "oklch(0.82 0.15 75)" } },
  { label: "星云", value: "violet-neon", primary: { light: "oklch(0.52 0.16 295)", dark: "oklch(0.8 0.16 295)" } },
  { label: "冷钢", value: "steel-neon", primary: { light: "oklch(0.5 0.15 250)", dark: "oklch(0.8 0.15 250)" } },
  { label: "极限", value: "contrast-neon", primary: { light: "oklch(0.42 0.15 160)", dark: "oklch(0.88 0.2 160)" } },
];

const generatedBlock = `// --- generated:themePresets:start ---

export const THEME_PRESET_OPTIONS = ${JSON.stringify(presets, null, 2)} as const;

export const THEME_PRESET_VALUES = THEME_PRESET_OPTIONS.map((p) => p.value);

export type ThemePreset = (typeof THEME_PRESET_OPTIONS)[number]["value"];

// --- generated:themePresets:end ---`;

const fileContent = fs.readFileSync(outputPath, "utf8");
const updated = fileContent.replace(
  /\/\/ --- generated:themePresets:start ---[\s\S]*?\/\/ --- generated:themePresets:end ---/,
  generatedBlock,
);

function main() {
  const biomeBin = require.resolve("@biomejs/biome/bin/biome");
  const formatted = execFileSync(process.execPath, [biomeBin, "format", "--stdin-file-path", outputPath], {
    input: updated,
    encoding: "utf8",
  });

  if (formatted === fileContent) {
    console.log("ℹ️  No changes in theme.ts");
    return;
  }
  fs.writeFileSync(outputPath, formatted, "utf8");
  console.log("✅ theme.ts 已更新（6 套主题预设）");
}

main();
