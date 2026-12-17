import type { ReactNode } from "react";

import type { Metadata } from "next";

import { APP_CONFIG } from "@/config/app-config";

import { CodeAuditShell } from "./_components/codeaudit-shell";

// 标签标题由 Next 原生 Metadata API 管理：路由段各自声明 title，SSR 首屏与客户端
// 导航都由 Next 写入 <head>，不再手工改 document.title（会被 Next 的 head 协调覆盖）。
export const metadata: Metadata = {
  title: APP_CONFIG.meta.codeAuditTitle,
};

export default function CodeAuditLayout({ children }: Readonly<{ children: ReactNode }>) {
  return <CodeAuditShell>{children}</CodeAuditShell>;
}
