import type { ReactNode } from "react";

/**
 * 账号页独立壳：不带渗透或审计任一侧栏。
 * 两个平台共用同一个账号页，若挂在某一侧布局下会带错平台的身份与导航。
 * GlobalGuardBanner 已由根布局全局渲染，这里不重复挂。
 */
export default function ProfileLayout({ children }: { readonly children: ReactNode }) {
  return (
    <div className="bg-background min-h-dvh">
      <main className="mx-auto flex min-h-dvh w-full max-w-5xl flex-col px-4 py-6 md:px-6">{children}</main>
    </div>
  );
}
