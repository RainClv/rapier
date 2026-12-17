"use client";

/**
 * 兼容层：设置页版式积木已提升为共享组件，统一从 @/components/settings-kit 导出。
 * 保留本文件是为了不破坏同目录下 update-card.tsx 的既有引用路径。
 */
export {
  SettingsCard,
  SettingsCollapse,
  SettingsInputRow,
  SettingsNav,
  SettingsSection,
  SettingsStatus,
  SettingsSwitchRow,
  SettingsToolbar,
} from "@/components/settings-kit";
