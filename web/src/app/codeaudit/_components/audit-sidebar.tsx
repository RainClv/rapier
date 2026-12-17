"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import {
  ClipboardList,
  FileSearch2,
  FileTextIcon,
  MessagesSquare,
  PanelLeftClose,
  PanelLeftOpen,
  Settings2,
  Sparkles,
} from "lucide-react";

import { NavUser } from "@/app/(main)/_components/sidebar/nav-user";
import { WorkspaceSwitcher } from "@/app/(main)/_components/sidebar/workspace-switcher";
import { RapierLogo } from "@/components/rapier-logo";
import { Button } from "@/components/ui/button";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { useCurrentUser } from "@/hooks/use-current-user";

// 侧栏按审计流水线四步组织：发起 → 任务进度 → 漏洞复核 → 报告。
// 与旧的并列式导航相比，状态沿一条线流动，每一步都能进到下一步。
const AUDIT_NAV = [
  { title: "发起审计", url: "/codeaudit", icon: Sparkles, exact: true },
  { title: "任务与进度", url: "/codeaudit/tasks", icon: ClipboardList },
  { title: "漏洞复核", url: "/codeaudit/findings", icon: FileSearch2 },
  { title: "审计报告", url: "/codeaudit/reports", icon: FileTextIcon },
];
// 审计对话此前只有 URL / 任务内入口，侧栏看不到；它是复核与追问的常用入口，补进「平台工具」。
const AUDIT_TOOL_NAV = [
  { title: "审计对话", url: "/codeaudit/chat", icon: MessagesSquare },
  { title: "审计配置", url: "/codeaudit/settings", icon: Settings2 },
];

function AuditCollapseButton() {
  const { state, toggleSidebar } = useSidebar();
  const collapsed = state === "collapsed";
  const label = collapsed ? "展开侧栏" : "收起侧栏";
  return (
    <Button
      aria-label={label}
      className="text-sidebar-foreground/55 hover:bg-sidebar-accent hover:text-sidebar-foreground shrink-0"
      data-sidebar="trigger"
      data-slot="sidebar-trigger"
      onClick={toggleSidebar}
      size="icon-sm"
      title={label}
      variant="ghost"
    >
      {collapsed ? <PanelLeftOpen /> : <PanelLeftClose />}
    </Button>
  );
}

/**
 * 代码审计平台的专属侧栏。
 * 与渗透测试的 AppSidebar 完全独立：只承载审计自己的流程与工具入口，
 * 不加载任务上下文、渗透导航组或任何资产/流量语义。
 */
export function AuditSidebar(props: React.ComponentProps<typeof Sidebar>) {
  const pathname = usePathname();
  const currentUser = useCurrentUser();

  const normalized = pathname.replace(/\/+$/, "") || "/";
  const isActive = (item: (typeof AUDIT_NAV)[number]) =>
    item.exact ? normalized === item.url : normalized === item.url || normalized.startsWith(`${item.url}/`);

  return (
    <Sidebar {...props}>
      <SidebarHeader>
        <div className="flex items-center gap-1 group-data-[collapsible=icon]:justify-center">
          <SidebarMenu className="min-w-0 flex-1 group-data-[collapsible=icon]:hidden">
            <SidebarMenuItem>
              <SidebarMenuButton asChild>
                <Link prefetch={false} href="/codeaudit">
                  {/* 与渗透侧栏同构：同一枚高对比 logo、同一种承托底色，只有名称不同。 */}
                  <span className="brand-logo flex size-8 shrink-0 items-center justify-center rounded-[9px] bg-black/70 ring-1 ring-white/15">
                    <RapierLogo variant="mark" size={22} tone="onDark" label="RAPIER" />
                  </span>
                  <span className="text-base font-semibold">代码审计</span>
                </Link>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
          <AuditCollapseButton />
        </div>
        <div className="group-data-[collapsible=icon]:hidden">
          <WorkspaceSwitcher current="codeaudit" />
        </div>
      </SidebarHeader>

      <SidebarContent>
        <SidebarGroup>
          <SidebarGroupLabel>审计流程</SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>
              {AUDIT_NAV.map((item, i) => (
                <SidebarMenuItem key={item.url}>
                  <SidebarMenuButton asChild isActive={isActive(item)} tooltip={item.title}>
                    <Link prefetch={false} href={item.url}>
                      <item.icon />
                      <span>{item.title}</span>
                      <span className="text-muted-foreground ml-auto text-[12px] tabular-nums">{i + 1}</span>
                    </Link>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
        <SidebarGroup>
          <SidebarGroupLabel>平台工具</SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>
              {AUDIT_TOOL_NAV.map((item) => (
                <SidebarMenuItem key={item.url}>
                  <SidebarMenuButton asChild isActive={isActive(item)} tooltip={item.title}>
                    <Link prefetch={false} href={item.url}>
                      <item.icon />
                      <span>{item.title}</span>
                    </Link>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>

      <SidebarFooter>
        <NavUser mode="codeaudit" user={currentUser} />
      </SidebarFooter>
    </Sidebar>
  );
}
