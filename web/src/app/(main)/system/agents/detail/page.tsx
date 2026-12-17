"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, BotIcon } from "lucide-react";

import { AgentEditor } from "@/components/agent-editor";
import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { Button } from "@/components/ui/button";

// Deep-link editor page for one agent. The primary flow is the drawer on
// /system/agents; this page reuses the same AgentEditor component full-width so a
// direct URL (or an external link) still opens the editor.
function AgentDetailInner() {
  const searchParams = useSearchParams();
  const key = searchParams.get("key") ?? "";

  return (
    <PageShell mode="fullHeight">
      <div className="flex h-full min-h-0 flex-col gap-4 px-4 py-4 md:px-6 md:py-6">
        <PageHeader
          icon={<BotIcon />}
          title="Agent 详情"
          scope="全局"
          description={
            key ? (
              <span className="font-mono">agent_id={key}</span>
            ) : (
              "从 Agent 清单进入；侧栏父项「模型与 Agent」保持高亮"
            )
          }
          actions={
            <Button asChild variant="outline" size="sm">
              <Link href="/system/agents">
                <ArrowLeftIcon className="size-4" /> 返回 Agent 清单
              </Link>
            </Button>
          }
        />
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-lg border">
          <AgentEditor agentKey={key} />
        </div>
      </div>
    </PageShell>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function AgentDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <AgentDetailInner />
    </React.Suspense>
  );
}
