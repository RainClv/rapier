"use client"

import { Toaster as Sonner, type ToasterProps } from "sonner"
import { CircleCheckIcon, InfoIcon, TriangleAlertIcon, OctagonXIcon, Loader2Icon } from "lucide-react"

import { usePreferencesStore } from "@/stores/preferences/preferences-provider"

/**
 * Toast 的主题必须跟应用主题走。
 *
 * 这里原来调 `next-themes` 的 `useTheme()`，但全项目根本没有 `<ThemeProvider>`：
 * 主题是自研 Zustand store + `document.documentElement.classList` 实现的。结果
 * `theme` 恒为 `"system"`，用户手动切深色/浅色时只有 Toast 不跟随。
 * 改读 `resolvedThemeMode`（已经解析过 system 的真实值），并把 `themeMode: "system"`
 * 保留给 Sonner 自己监听系统变化——但以我们解析出的值为准。
 */
const Toaster = ({ ...props }: ToasterProps) => {
  const resolvedThemeMode = usePreferencesStore((s) => s.resolvedThemeMode)

  return (
    <Sonner
      theme={(resolvedThemeMode ?? "dark") as ToasterProps["theme"]}
      className="toaster group"
      icons={{
        success: (
          <CircleCheckIcon className="size-4" />
        ),
        info: (
          <InfoIcon className="size-4" />
        ),
        warning: (
          <TriangleAlertIcon className="size-4" />
        ),
        error: (
          <OctagonXIcon className="size-4" />
        ),
        loading: (
          <Loader2Icon className="size-4 animate-spin" />
        ),
      }}
      style={
        {
          "--normal-bg": "var(--popover)",
          "--normal-text": "var(--popover-foreground)",
          "--normal-border": "var(--border)",
          "--border-radius": "var(--radius)",
        } as React.CSSProperties
      }
      toastOptions={{
        classNames: {
          toast: "cn-toast",
        },
      }}
      {...props}
    />
  )
}

export { Toaster }
