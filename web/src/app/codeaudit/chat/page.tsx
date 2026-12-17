"use client";

import * as React from "react";
import { Suspense } from "react";

import { useSearchParams } from "next/navigation";

import {
  BotIcon,
  MessageSquareIcon,
  MoreHorizontalIcon,
  PencilIcon,
  PlusIcon,
  SearchIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { AuditThread } from "@/app/codeaudit/_components/audit-thread";
import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { ScrollArea } from "@/components/ui/scroll-area";
import { api } from "@/lib/api";
import { fmtStamp } from "@/lib/time";
import type { Conversation } from "@/lib/types";
import { cn } from "@/lib/utils";

function timeLabel(ts?: string): string {
  if (!ts) return "";
  const label = fmtStamp(ts);
  return label === "—" ? "" : label;
}

/**
 * 代码审计对话页：独立于渗透 chat，只列 agent_key=codeaudit 的会话。
 * 会话与审计任务一一绑定（建任务时自动建会话），这里也能单独新建自由审计会话。
 */
function AuditChatWorkspace() {
  const searchParams = useSearchParams();
  const [convs, setConvs] = React.useState<Conversation[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [selected, setSelected] = React.useState<number | null>(null);
  const [search, setSearch] = React.useState("");
  const [renaming, setRenaming] = React.useState<Conversation | null>(null);
  const [renameValue, setRenameValue] = React.useState("");
  const [deleteTarget, setDeleteTarget] = React.useState<Conversation | null>(null);

  const load = React.useCallback(async () => {
    try {
      const all = await api.conversations();
      setConvs(all.filter((c) => c.agent_key === "codeaudit"));
    } catch (e) {
      toast.error(`会话列表加载失败：${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  // 支持 ?conv=<id> 深链（任务详情「复核对话」跳过来）。
  const deepLinkConsumed = React.useRef(false);
  React.useEffect(() => {
    if (deepLinkConsumed.current) return;
    const raw = searchParams.get("conv");
    if (!raw) return;
    const id = Number(raw);
    if (Number.isFinite(id) && id > 0) {
      deepLinkConsumed.current = true;
      setSelected(id);
    }
  }, [searchParams]);

  const filtered = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return convs;
    return convs.filter((c) => (c.title || "审计会话").toLowerCase().includes(q));
  }, [convs, search]);

  const active = convs.find((c) => c.id === selected) ?? null;

  async function createConv() {
    try {
      const conv = await api.createConversation("codeaudit", "新的审计会话");
      await load();
      setSelected(conv.id);
      toast.success("已新建审计会话");
    } catch (e) {
      toast.error(`新建失败：${(e as Error).message}`);
    }
  }

  async function saveRename() {
    if (!renaming || !renameValue.trim()) return;
    try {
      await api.renameConversation(renaming.id, renameValue.trim());
      setRenaming(null);
      await load();
      toast.success("已重命名");
    } catch (e) {
      toast.error(`重命名失败：${(e as Error).message}`);
    }
  }

  async function removeConv() {
    if (!deleteTarget) return;
    try {
      await api.deleteConversation(deleteTarget.id);
      if (selected === deleteTarget.id) setSelected(null);
      setDeleteTarget(null);
      await load();
      toast.success("会话已删除");
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    }
  }

  return (
    <PageShell mode="fullHeight" className="gap-4 px-4 py-4 md:px-6 md:py-6">
      <PageHeader
        icon={<MessageSquareIcon />}
        title="审计对话"
        scope="审计作用域"
        description="与审计助手讨论源码、复核候选、撰写结论"
        actions={
          <Button size="sm" onClick={() => void createConv()}>
            <PlusIcon /> 新建会话
          </Button>
        }
      />

      <div className="grid min-h-0 flex-1 gap-4 lg:grid-cols-[18rem_minmax(0,1fr)] xl:grid-cols-[20rem_minmax(0,1fr)]">
        {/* 会话列表 */}
        <Card className="flex min-h-[24rem] flex-col gap-0 overflow-hidden py-0 lg:min-h-0">
          <div className="border-b p-2.5">
            <InputGroup>
              <InputGroupInput
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索会话…"
                aria-label="搜索审计会话"
              />
              <InputGroupAddon>
                <SearchIcon aria-hidden="true" />
              </InputGroupAddon>
            </InputGroup>
          </div>
          <ScrollArea className="min-h-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!">
            {loading ? (
              <div className="text-muted-foreground py-10 text-center text-sm">加载中…</div>
            ) : filtered.length === 0 ? (
              <div className="text-muted-foreground flex flex-col items-center gap-2 px-4 py-12 text-center text-sm">
                <BotIcon className="size-7" />
                <p>{search ? "没有匹配的会话" : "还没有审计会话"}</p>
                {!search && (
                  <Button size="sm" variant="outline" onClick={() => void createConv()}>
                    <PlusIcon /> 新建会话
                  </Button>
                )}
              </div>
            ) : (
              <div className="divide-border divide-y">
                {filtered.map((c) => (
                  <div
                    key={c.id}
                    className={cn(
                      "hover:bg-accent/40 flex items-center gap-1 px-2 py-2 transition-colors",
                      selected === c.id && "bg-accent/60",
                    )}
                  >
                    <button type="button" className="min-w-0 flex-1 text-left" onClick={() => setSelected(c.id)}>
                      <p className="truncate text-sm font-medium">{c.title || "审计会话"}</p>
                      <p className="text-muted-foreground truncate text-[12px] tabular-nums">
                        {timeLabel(c.updated_at)}
                      </p>
                    </button>
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button variant="ghost" size="icon-sm" className="text-muted-foreground shrink-0">
                          <MoreHorizontalIcon />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end">
                        <DropdownMenuItem
                          onSelect={() => {
                            setRenaming(c);
                            setRenameValue(c.title || "");
                          }}
                        >
                          <PencilIcon /> 重命名
                        </DropdownMenuItem>
                        <DropdownMenuItem variant="destructive" onSelect={() => setDeleteTarget(c)}>
                          <Trash2Icon /> 删除
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </div>
                ))}
              </div>
            )}
          </ScrollArea>
        </Card>

        {/* 对话区 */}
        <Card className="flex min-h-[32rem] flex-col gap-0 overflow-hidden py-0 lg:min-h-0">
          {active ? (
            <AuditThread conversationId={active.id} onConvUpdated={() => void load()} />
          ) : (
            <div className="text-muted-foreground flex h-full flex-col items-center justify-center gap-2 text-sm">
              <MessageSquareIcon className="size-8 opacity-40" />
              <p>选择一个会话开始审计对话</p>
              <p className="max-w-sm text-center text-xs">
                每个审计任务会自动绑定一个会话；也可以在这里新建自由会话讨论源码片段。
              </p>
            </div>
          )}
        </Card>
      </div>

      {/* 重命名弹窗 */}
      <AlertDialog open={renaming !== null} onOpenChange={(v) => !v && setRenaming(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>重命名审计会话</AlertDialogTitle>
            <AlertDialogDescription>给会话一个便于辨认的名称。</AlertDialogDescription>
          </AlertDialogHeader>
          <Input
            value={renameValue}
            onChange={(e) => setRenameValue(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void saveRename();
            }}
            autoFocus
            className="text-sm"
          />
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void saveRename()} disabled={!renameValue.trim()}>
              保存
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* 删除确认 */}
      <AlertDialog open={deleteTarget !== null} onOpenChange={(v) => !v && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除会话「{deleteTarget?.title || "审计会话"}」？</AlertDialogTitle>
            <AlertDialogDescription>会话的消息时间线会一并移除，此操作不可撤销。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void removeConv()}>删除</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </PageShell>
  );
}

export default function AuditChatPage() {
  return (
    <Suspense fallback={<div className="text-muted-foreground py-16 text-center text-sm">加载中…</div>}>
      <AuditChatWorkspace />
    </Suspense>
  );
}
