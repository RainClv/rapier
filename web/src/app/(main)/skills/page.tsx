"use client";

import * as React from "react";

import { Layers3Icon, Settings2Icon } from "lucide-react";

import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { cn } from "@/lib/utils";

import { SkillAtlasView } from "./_components/skill-atlas-view";
import { SkillsManageView } from "./_components/skills-manage-view";

type View = "atlas" | "files";

/** 从 URL hash 解析当前视图：#files / #manage → 文件管理，其余（含 #atlas）→ 图谱。 */
function viewFromHash(hash: string): View {
  return hash === "#files" || hash === "#manage" ? "files" : "atlas";
}

export default function SkillsUnifiedPage() {
  const [view, setView] = React.useState<View>("atlas");
  React.useEffect(() => {
    const sync = () => setView(viewFromHash(window.location.hash));
    sync();
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);

  const switchView = React.useCallback((next: View) => {
    setView(next);
    window.history.replaceState(null, "", next === "files" ? "#files" : "#atlas");
  }, []);

  return (
    <PageShell mode="fullHeight">
      <div className="flex h-full min-h-0 flex-col">
        <div className="px-4 pt-4 md:px-6">
          <PageHeader
            title="技能中心"
            description="单一壳层双视图：图谱用于浏览与学习，文件视图用于新建、编辑与授权。"
            scope="GLOBAL"
            icon={<Layers3Icon />}
            actions={
              <div className="flex items-center gap-1 rounded-md border bg-muted/40 p-1">
                <ViewTab
                  active={view === "atlas"}
                  onClick={() => switchView("atlas")}
                  icon={Layers3Icon}
                  label="图谱"
                />
                <ViewTab
                  active={view === "files"}
                  onClick={() => switchView("files")}
                  icon={Settings2Icon}
                  label="文件"
                />
              </div>
            }
          />
        </div>

        {/* 两个视图各自管自己的滚动与加载；切换只挂载其一，互不干扰。 */}
        <div className="min-h-0 flex-1 overflow-hidden">
          {view === "atlas" ? <SkillAtlasView /> : <SkillsManageView embedded />}
        </div>
      </div>
    </PageShell>
  );
}

function ViewTab({
  active,
  onClick,
  icon: Icon,
  label,
}: {
  active: boolean;
  onClick: () => void;
  icon: React.ElementType;
  label: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        "flex items-center gap-1.5 rounded px-3 py-1.5 text-sm transition-colors",
        active ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground",
      )}
    >
      <Icon className="h-3.5 w-3.5" />
      {label}
    </button>
  );
}
