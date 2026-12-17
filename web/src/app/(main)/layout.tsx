import type { ReactNode } from "react";

import type { Metadata } from "next";

import { APP_CONFIG } from "@/config/app-config";

import { MainShell } from "./_components/main-shell";

// 渗透工作台标签标题。显式声明，确保从代码审计切回来时 Next 把 <title> 重置为渗透标题。
export const metadata: Metadata = {
  title: APP_CONFIG.meta.title,
};

export default function Layout({ children }: Readonly<{ children: ReactNode }>) {
  return <MainShell>{children}</MainShell>;
}
