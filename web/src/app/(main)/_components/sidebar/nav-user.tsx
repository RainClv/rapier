"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { ChevronsUpDown, LogOut } from "lucide-react";

import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem, useSidebar } from "@/components/ui/sidebar";
import { auth } from "@/lib/auth";
import type { WorkMode } from "@/lib/work-mode";

/**
 * 侧栏底部的账号入口。
 *
 * 这里只做「你是谁 + 去哪」：账号页入口、退出登录。不再把外观主题、
 * 工作台切换、修改密码、版本更新塞进同一个菜单——那些各归其位：
 * - 主题：只在各自平台（渗透系统配置 / 审计配置）的「外观与主题」里
 * - 平台切换：只在侧栏顶部的工作台切换器（WorkspaceSwitcher）里
 * - 修改密码：只在账号页 /profile 里
 * - 版本更新：只在渗透侧系统配置「版本更新」里
 */
export function NavUser({
  user,
  mode = "pentest",
}: {
  readonly user: {
    readonly name: string;
    readonly email: string;
    readonly avatar: string;
    readonly role: string;
  };
  /** 当前所在平台：决定账号页的「返回」落点与菜单文案。 */
  readonly mode?: WorkMode;
}) {
  const { isMobile, setOpenMobile } = useSidebar();
  const router = useRouter();

  function handleLogout() {
    auth.clearToken();
    window.location.href = "/login";
  }

  function openProfile() {
    if (isMobile) setOpenMobile(false);
    router.push("/profile");
  }

  const platformLabel = mode === "codeaudit" ? "代码审计平台" : "渗透测试平台";

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <SidebarMenuButton
              size="lg"
              className="data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground"
            >
              <div className="bg-primary/15 text-primary flex size-8 shrink-0 items-center justify-center rounded-lg text-xs font-semibold">
                {(user.name || "?").slice(0, 1).toUpperCase()}
              </div>
              <div className="grid min-w-0 flex-1 text-left text-sm leading-tight">
                <span className="truncate font-medium">{user.name || "未登录"}</span>
                <span className="text-muted-foreground truncate text-xs">{platformLabel}</span>
              </div>
              <ChevronsUpDown className="text-muted-foreground ml-auto size-3.5 shrink-0" />
            </SidebarMenuButton>
          </DropdownMenuTrigger>
          <DropdownMenuContent
            className="w-(--radix-dropdown-menu-trigger-width) min-w-56 rounded-lg"
            side={isMobile ? "bottom" : "right"}
            align="end"
            sideOffset={4}
          >
            <DropdownMenuLabel className="p-0 font-normal">
              <div className="flex items-center gap-2 px-1 py-1.5 text-left text-sm">
                <div className="bg-primary/15 text-primary flex size-9 shrink-0 items-center justify-center rounded-lg text-sm font-semibold">
                  {(user.name || "?").slice(0, 1).toUpperCase()}
                </div>
                <div className="grid min-w-0 flex-1 text-left text-sm leading-tight">
                  <span className="truncate font-medium">{user.name || "未登录"}</span>
                  <span className="text-muted-foreground truncate text-xs">{user.role}</span>
                </div>
              </div>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuItem onSelect={openProfile}>账号与安全</DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={handleLogout} className="text-destructive focus:text-destructive">
              <LogOut />
              退出登录
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}
