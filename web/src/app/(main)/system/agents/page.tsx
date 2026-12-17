"use client";

import * as React from "react";

import { Bot, PlusIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { AgentEditor } from "@/components/agent-editor";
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
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api";
import type { Agent } from "@/lib/types";

// AgentScope 是列表筛选档：内置 Agent 由代码定义、不可删，自定义的可删。
type AgentScope = "all" | "builtin" | "custom";

// inScope 判断一个 Agent 是否落在当前筛选档。
function inScope(agent: Agent, scope: AgentScope): boolean {
  if (scope === "all") return true;
  return scope === "builtin" ? agent.builtin : !agent.builtin;
}

// AgentGridCard is one clickable tile opening the agent's editor drawer. Custom
// (non-builtin) agents get a checkbox (for bulk cleanup) and a delete button.
function AgentGridCard({
  agent,
  selected,
  onToggleSelected,
  onOpen,
  onDeleted,
}: {
  agent: Agent;
  selected: boolean;
  onToggleSelected: (checked: boolean) => void;
  onOpen: () => void;
  onDeleted: () => void;
}) {
  async function del() {
    try {
      await api.deleteAgent(agent.key);
      toast.success(`已删除 Agent「${agent.name}」`);
      onDeleted();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  }
  return (
    <div className="group hover:border-primary/50 relative flex h-full flex-col rounded-lg border p-4 transition-colors">
      {/* 勾选框与删除按钮放在主按钮**外面**做兄弟节点：整卡仍是原生 <button>，
          既保留键盘可达，又不会出现按钮嵌套的非法结构。 */}
      <div className="flex h-full items-start gap-2">
        {!agent.builtin && (
          <Checkbox
            checked={selected}
            onCheckedChange={(v) => onToggleSelected(v === true)}
            className="mt-0.5"
            aria-label={`选择 Agent ${agent.name}`}
          />
        )}
        <button type="button" onClick={onOpen} className="flex h-full min-w-0 flex-1 flex-col gap-2 text-left">
          <div className="flex flex-wrap items-center gap-2 pr-8">
            <Bot className="text-muted-foreground size-4" />
            <span className="text-sm font-medium">{agent.name}</span>
            <span className="text-muted-foreground font-mono text-xs">{agent.key}</span>
            {agent.builtin ? (
              <Badge variant="secondary" className="px-1.5 py-0 text-[12px]">
                内置
              </Badge>
            ) : (
              <Badge variant="outline" className="px-1.5 py-0 text-[12px]">
                自定义
              </Badge>
            )}
            {!agent.enabled && (
              <Badge variant="outline" className="text-destructive px-1.5 py-0 text-[12px]">
                已停用
              </Badge>
            )}
          </div>
          <p className="text-muted-foreground line-clamp-2 min-h-8 text-xs">
            {agent.description?.trim() ? agent.description : "（无描述）"}
          </p>
          {/* mt-auto：卡片等高时把计数条压到底部，同一行卡片对齐。 */}
          <div className="text-muted-foreground mt-auto flex flex-wrap gap-1.5 pt-1 text-[12px]">
            <span className="rounded border px-1.5 py-0.5">MCP {agent.mcp_count ?? 0}</span>
            <span className="rounded border px-1.5 py-0.5">Skill {agent.skill_count ?? 0}</span>
            <span className="rounded border px-1.5 py-0.5">工具 {agent.tool_count ?? 0}</span>
          </div>
        </button>
      </div>
      {!agent.builtin && (
        <AlertDialog>
          <AlertDialogTrigger asChild>
            <Button
              variant="ghost"
              size="icon-sm"
              className="text-muted-foreground hover:text-destructive absolute top-2 right-2 opacity-60 transition-opacity group-hover:opacity-100"
              onClick={(e) => e.stopPropagation()}
              aria-label={`删除 Agent ${agent.name}`}
            >
              <Trash2Icon className="size-3.5" />
            </Button>
          </AlertDialogTrigger>
          <AlertDialogContent onClick={(e) => e.stopPropagation()}>
            <AlertDialogHeader>
              <AlertDialogTitle>删除 Agent「{agent.name}」？</AlertDialogTitle>
              <AlertDialogDescription>
                将一并删除它的提示词、变量、可见性与工具绑定。此操作不可撤销。
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>取消</AlertDialogCancel>
              <AlertDialogAction onClick={del}>删除</AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
    </div>
  );
}

function CreateAgentDialog({ onCreated }: { onCreated: (key: string) => void }) {
  const [open, setOpen] = React.useState(false);
  const [key, setKey] = React.useState("");
  const [name, setName] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  async function create() {
    setBusy(true);
    try {
      const a = await api.createAgent(key.trim(), name.trim(), description.trim());
      toast.success(`已创建 Agent「${a.name}」`);
      setOpen(false);
      setKey("");
      setName("");
      setDescription("");
      onCreated(a.key);
    } catch (e) {
      toast.error("创建失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const keyOk = /^[a-z][a-z0-9_]*$/.test(key.trim());
  const canCreate = keyOk && name.trim().length > 0 && !busy;

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm">
          <PlusIcon /> 新建 Agent
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>新建自定义 Agent</DialogTitle>
          <DialogDescription>
            创建一个会话型助手。key 用于内部标识，创建后不可更改；名称与描述用于识别。
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-4 py-2">
          <div className="grid gap-1.5">
            <Label htmlFor="agent-key">Key</Label>
            <Input
              id="agent-key"
              placeholder="如 research_helper"
              value={key}
              onChange={(e) => setKey(e.target.value)}
              className="font-mono"
            />
            {key.length > 0 && !keyOk && (
              <span className="text-destructive text-xs">小写字母开头，仅含小写字母/数字/下划线</span>
            )}
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="agent-name">名称</Label>
            <Input id="agent-name" placeholder="如 研究助手" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="agent-desc">描述</Label>
            <Textarea
              id="agent-desc"
              placeholder="一句话说明这个 Agent 是干什么的"
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
        </div>
        <DialogFooter>
          <Button onClick={create} disabled={!canCreate}>
            创建
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export default function AgentsPage() {
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [editKey, setEditKey] = React.useState<string | null>(null);
  const [scope, setScope] = React.useState<AgentScope>("all");
  const [query, setQuery] = React.useState("");
  // 批量清理：任务运行会自动派生 lock_agent_* 之类的临时 Agent，堆在列表里会淹没
  // 真正的助手，所以自定义 Agent 支持勾选后一次删除（内置的不可删，不给勾选框）。
  const [selected, setSelected] = React.useState<Set<string>>(new Set());
  const [bulkOpen, setBulkOpen] = React.useState(false);
  const [bulkDeleting, setBulkDeleting] = React.useState(false);

  const reload = React.useCallback(() => {
    api
      .agents()
      .then((list) => {
        setAgents(list);
        // 刷新后把已经不存在的 key 从勾选里摘掉（例如刚从编辑器删除）。
        setSelected((prev) => {
          const alive = new Set(list.map((a) => a.key));
          const next = new Set([...prev].filter((k) => alive.has(k)));
          return next.size === prev.size ? prev : next;
        });
      })
      .catch(() => setAgents([]))
      .finally(() => setLoading(false));
  }, []);
  React.useEffect(() => {
    reload();
  }, [reload]);

  const counts = React.useMemo(
    () => ({
      all: agents.length,
      builtin: agents.filter((a) => a.builtin).length,
      custom: agents.filter((a) => !a.builtin).length,
    }),
    [agents],
  );

  const visible = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return agents
      .filter((a) => inScope(a, scope))
      .filter((a) => {
        if (!q) return true;
        return [a.name, a.key, a.description ?? ""].some((v) => v.toLowerCase().includes(q));
      })
      .sort((a, b) => Number(b.builtin) - Number(a.builtin) || a.name.localeCompare(b.name, "zh-Hans-CN"));
  }, [agents, scope, query]);

  const editing = agents.find((a) => a.key === editKey) ?? null;

  const toggleSelected = (key: string, checked: boolean) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (checked) next.add(key);
      else next.delete(key);
      return next;
    });
  };

  // 全选范围只覆盖当前可见的自定义 Agent —— 内置的删不掉，勾了也无意义。
  const selectableKeys = visible.filter((a) => !a.builtin).map((a) => a.key);
  const allSelected = selectableKeys.length > 0 && selectableKeys.every((k) => selected.has(k));
  const toggleSelectAll = () => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (allSelected) {
        selectableKeys.forEach((k) => {
          next.delete(k);
        });
      } else {
        selectableKeys.forEach((k) => {
          next.add(k);
        });
      }
      return next;
    });
  };

  // 逐条删除：单条接口没有事务语义，失败的不算成功，最后按结果汇总提示。
  const bulkDelete = async () => {
    const keys = [...selected];
    if (keys.length === 0 || bulkDeleting) return;
    setBulkDeleting(true);
    const failed: string[] = [];
    for (const key of keys) {
      try {
        await api.deleteAgent(key);
      } catch {
        failed.push(key);
      }
    }
    const okCount = keys.length - failed.length;
    if (okCount > 0) toast.success(`已删除 ${okCount} 个 Agent`);
    if (failed.length > 0) toast.error(`${failed.length} 个删除失败：${failed.join("、")}`);
    setSelected(new Set(failed));
    setBulkDeleting(false);
    if (failed.length === 0) setBulkOpen(false);
    reload();
  };

  return (
    <PageShell mode="scroll">
      <div className="flex flex-1 flex-col gap-4 md:gap-6">
        <PageHeader
          icon={<Bot />}
          title="模型与 Agent · Agent 清单"
          scope="全局"
          description="内置 Agent 的提示词/配置，以及自定义会话 Agent 的创建与管理"
          actions={
            <CreateAgentDialog
              onCreated={(key) => {
                reload();
                setEditKey(key);
              }}
            />
          }
        />

        <div className="flex flex-wrap items-center gap-2">
          <InputGroup className="max-w-xs min-w-[12rem] flex-1">
            <InputGroupAddon>
              <SearchIcon aria-hidden="true" />
            </InputGroupAddon>
            <InputGroupInput
              placeholder="搜索名称 / key / 描述"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label="搜索 Agent"
            />
          </InputGroup>
          <ToggleGroup
            type="single"
            value={scope}
            onValueChange={(v) => v && setScope(v as AgentScope)}
            variant="outline"
            size="sm"
            spacing={0}
          >
            <ToggleGroupItem value="all">全部 {counts.all}</ToggleGroupItem>
            <ToggleGroupItem value="builtin">内置 {counts.builtin}</ToggleGroupItem>
            <ToggleGroupItem value="custom">自定义 {counts.custom}</ToggleGroupItem>
          </ToggleGroup>
          {selectableKeys.length > 0 && (
            <Button variant="outline" size="sm" onClick={toggleSelectAll}>
              {allSelected ? "取消全选" : `全选自定义 (${selectableKeys.length})`}
            </Button>
          )}
          {selected.size > 0 && (
            <Button variant="destructive" size="sm" onClick={() => setBulkOpen(true)}>
              <Trash2Icon className="size-3.5" /> 删除已选 ({selected.size})
            </Button>
          )}
          <span className="text-muted-foreground ml-auto text-xs tabular-nums">
            显示 {visible.length} / {agents.length}
          </span>
        </div>

        <Card>
          <CardHeader>
            <CardTitle>Agent 清单</CardTitle>
            <CardDescription>
              内置 Agent 由代码定义（提示词与可见资源可改，不可删除）；自定义 Agent 可停用或删除。
            </CardDescription>
          </CardHeader>
          <CardContent>
            {loading && (
              <p className="text-muted-foreground flex items-center justify-center gap-2 py-10 text-sm">
                <Spinner /> 加载中…
              </p>
            )}
            {!loading && visible.length === 0 && (
              <div className="text-muted-foreground py-10 text-center text-sm">
                {agents.length === 0
                  ? "还没有任何 Agent。点击右上角「新建 Agent」创建一个会话型助手。"
                  : "没有匹配的 Agent，换个关键词或筛选条件。"}
              </div>
            )}
            {!loading && visible.length > 0 && (
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {visible.map((a) => (
                  <AgentGridCard
                    key={a.key}
                    agent={a}
                    selected={selected.has(a.key)}
                    onToggleSelected={(checked) => toggleSelected(a.key, checked)}
                    onOpen={() => setEditKey(a.key)}
                    onDeleted={reload}
                  />
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <AlertDialog
          open={bulkOpen}
          onOpenChange={(o) => {
            if (!bulkDeleting) setBulkOpen(o);
          }}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>删除勾选的 {selected.size} 个 Agent？</AlertDialogTitle>
              <AlertDialogDescription>
                将一并删除它们的提示词、变量、可见性与工具绑定；已绑定这些 Agent 的会话不再可用。此操作不可撤销。
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={bulkDeleting}>取消</AlertDialogCancel>
              <AlertDialogAction
                disabled={bulkDeleting}
                onClick={(e) => {
                  e.preventDefault();
                  void bulkDelete();
                }}
              >
                {bulkDeleting && <Spinner data-icon="inline-start" />}
                {bulkDeleting ? "删除中…" : `删除 ${selected.size} 个`}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>

        <Sheet open={!!editing} onOpenChange={(o) => !o && setEditKey(null)}>
          <SheetContent side="right" className="flex flex-col gap-0 p-0 data-[side=right]:w-[clamp(320px,48vw,680px)]">
            {editing && (
              <>
                <SheetHeader className="px-4">
                  <SheetTitle className="flex items-center gap-2">
                    {editing.name}
                    <span className="text-muted-foreground font-mono text-xs">{editing.key}</span>
                    {!editing.builtin && (
                      <Badge variant="outline" className="px-1.5 py-0 text-[12px]">
                        自定义
                      </Badge>
                    )}
                  </SheetTitle>
                  <SheetDescription>{editing.description || "提示词、配置、可见资源与工具绑定"}</SheetDescription>
                </SheetHeader>
                <AgentEditor agentKey={editing.key} onSaved={reload} />
              </>
            )}
          </SheetContent>
        </Sheet>
      </div>
    </PageShell>
  );
}
