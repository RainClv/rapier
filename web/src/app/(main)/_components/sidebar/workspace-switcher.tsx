"use client";

import { useRouter } from "next/navigation";

import { Check, ChevronsUpDown, Code2, Radar } from "lucide-react";

import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem, useSidebar } from "@/components/ui/sidebar";
import { setLocalStorageValue } from "@/lib/local-storage.client";
import { cn } from "@/lib/utils";
import { WORK_MODE_KEY, type WorkMode, workModeDestination } from "@/lib/work-mode";

const MODES: { mode: WorkMode; label: string; hint: string; icon: typeof Radar }[] = [
  { mode: "pentest", label: "渗透测试平台", hint: "任务编排 · 资产与证据 · 流量取证", icon: Radar },
  { mode: "codeaudit", label: "代码审计平台", hint: "发起审计 · 复核 · 报告", icon: Code2 },
];

/**
 * 工作台切换器。
 *
 * 之前切换入口藏在左下角头像下拉菜单里（"切换到代码审计工作台"），而 select-mode
 * 页面还写着「可随时在右上角切换」——桌面端顶栏早撤了，右上角什么都没有。
 * 现在它固定在侧栏品牌行下方，永远是"我在哪个工作台"的唯一答案，也是切换入口。
 */
export function WorkspaceSwitcher({ current }: { current: WorkMode }) {
  const router = useRouter();
  const { isMobile, setOpenMobile } = useSidebar();
  const active = MODES.find((m) => m.mode === current) ?? MODES[0];
  const ActiveIcon = active.icon;

  function choose(mode: WorkMode) {
    setLocalStorageValue(WORK_MODE_KEY, mode);
    if (isMobile) setOpenMobile(false);
    router.replace(workModeDestination(mode));
  }

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <SidebarMenuButton
              size="lg"
              className="border-sidebar-border/70 data-[state=open]:bg-sidebar-accent h-9 rounded-md border border-dashed px-2"
            >
              <span className="bg-sidebar-accent text-sidebar-accent-foreground flex size-5 shrink-0 items-center justify-center rounded">
                <ActiveIcon className="size-3" />
              </span>
              <span className="min-w-0 flex-1 truncate text-left text-[13px] font-medium">{active.label}</span>
              <ChevronsUpDown className="text-sidebar-foreground/50 size-3.5 shrink-0" />
            </SidebarMenuButton>
          </DropdownMenuTrigger>
          <DropdownMenuContent
            align="start"
            className="w-(--radix-dropdown-menu-trigger-width) min-w-60"
            side={isMobile ? "bottom" : "right"}
            sideOffset={6}
          >
            <DropdownMenuLabel className="text-muted-foreground text-[12px] font-normal">切换平台</DropdownMenuLabel>
            {MODES.map((m) => {
              const Icon = m.icon;
              const isCurrent = m.mode === current;
              return (
                <DropdownMenuItem
                  key={m.mode}
                  onSelect={() => {
                    if (!isCurrent) choose(m.mode);
                  }}
                  className="gap-2"
                >
                  <Icon className={cn("size-4", isCurrent ? "text-primary" : "text-muted-foreground")} />
                  <span className="flex min-w-0 flex-1 flex-col">
                    <span className="text-[13px]">{m.label}</span>
                    <span className="text-muted-foreground text-[12px]">{m.hint}</span>
                  </span>
                  {isCurrent ? <Check className="text-primary size-3.5 shrink-0" /> : null}
                </DropdownMenuItem>
              );
            })}
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}
