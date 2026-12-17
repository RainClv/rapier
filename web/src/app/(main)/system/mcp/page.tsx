"use client";

import * as React from "react";

import { PlusIcon, RefreshCwIcon, ServerIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Agent, MCPServer, MCPTool } from "@/lib/types";

type Transport = "stdio" | "http" | "sse";
type FormState = {
  name: string;
  transport: Transport;
  command: string;
  args: string;
  url: string;
  env: string;
  insecure: boolean;
};
const emptyForm: FormState = {
  name: "",
  transport: "stdio",
  command: "",
  args: "",
  url: "",
  env: "",
  insecure: false,
};

export default function MCPPage() {
  const [servers, setServers] = React.useState<MCPServer[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [visibility, setVisibility] = React.useState<Record<number, string[]>>({});
  // 可见性面板默认只列内置 Agent：运行期自动派生的 lock_agent_* 会把真正要授权的
  // 几个挤没，需要时可一键展开全部。
  const [showAllAgents, setShowAllAgents] = React.useState(false);

  const [open, setOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<MCPServer | null>(null); // null = add mode
  const [pendingDelete, setPendingDelete] = React.useState<MCPServer | null>(null);
  const [tab, setTab] = React.useState<"config" | "tools">("config");
  const [form, setForm] = React.useState<FormState>(emptyForm);
  const [saving, setSaving] = React.useState(false);
  const [tools, setTools] = React.useState<MCPTool[]>([]);
  const [toolsLoading, setToolsLoading] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [probingId, setProbingId] = React.useState<number | null>(null);
  // 探测时间：后端 MCPServer DTO 不带连接态/时间戳，唯一可达性信号是缓存的工具列表。
  // 卡片上点「探测」成功即确认一次连接，记下时刻用于展示；后端不带该字段，纯前端记录。
  const [probeTimes, setProbeTimes] = React.useState<Record<number, number>>({});

  const load = React.useCallback(() => {
    api
      .agents()
      .then(setAgents)
      .catch(() => {
        /* 授权面板的 Agent 列表是辅助信息，取不到就沿用上一次快照 */
      });
    api
      .mcpServers()
      .then((ss) => {
        setServers(ss);
        for (const s of ss) {
          api
            .resourceVisibility("mcp", s.id)
            .then((ids) => setVisibility((v) => ({ ...v, [s.id]: ids })))
            .catch(() => {
              /* 单台取不到授权时留空，不影响其它卡片渲染 */
            });
        }
      })
      .catch(() => {
        /* 列表取不到时保留上一次结果，避免界面闪空 */
      });
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  // 内置 Agent 是固定的几个（目标拆解/规划/主控/执行/…），运行期派生的临时 Agent
  // 默认折叠，避免授权面板变成一屏 lock_agent。
  const builtinAgents = React.useMemo(() => agents.filter((a) => a.builtin), [agents]);
  const visibleAgents = showAllAgents ? agents : builtinAgents;

  function setF(patch: Partial<FormState>) {
    setForm((f) => ({ ...f, ...patch }));
  }

  function parseEnv(text: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf("=");
      if (idx > 0) {
        const key = trimmed.slice(0, idx).trim();
        if (key) out[key] = trimmed.slice(idx + 1).trim();
      }
    }
    return out;
  }
  function envToText(env: Record<string, string> | undefined): string {
    return Object.entries(env ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
  }

  function openAdd() {
    setEditing(null);
    setForm(emptyForm);
    setTools([]);
    setTab("config");
    setOpen(true);
  }

  function openEdit(s: MCPServer) {
    setEditing(s);
    setForm({
      name: s.name,
      transport: s.transport,
      command: s.command ?? "",
      args: (s.args ?? []).join(" "),
      url: s.url ?? "",
      env: envToText(s.env),
      insecure: s.insecure ?? false,
    });
    setTab("config");
    setOpen(true);
    void loadTools(s.id);
  }

  async function loadTools(id: number) {
    setToolsLoading(true);
    try {
      setTools(await api.mcpTools(id));
    } catch {
      setTools([]);
    } finally {
      setToolsLoading(false);
    }
  }

  async function saveForm() {
    if (!form.name.trim()) {
      toast.error("请填写名称");
      return;
    }
    if (form.transport === "stdio" && !form.command.trim()) {
      toast.error("请填写命令");
      return;
    }
    if (form.transport !== "stdio" && !form.url.trim()) {
      toast.error("请填写远程 URL");
      return;
    }
    setSaving(true);
    try {
      const base =
        form.transport !== "stdio"
          ? {
              transport: form.transport,
              url: form.url.trim(),
              command: "",
              args: [] as string[],
              env: parseEnv(form.env), // 远程模式下 env 即请求头
              insecure: form.insecure,
            }
          : {
              transport: "stdio" as const,
              command: form.command.trim(),
              args: form.args.trim() ? form.args.trim().split(/\s+/) : [],
              env: parseEnv(form.env),
              insecure: false,
            };
      await api.saveMcpServer({
        ...(editing ? { id: editing.id } : {}),
        name: form.name.trim(),
        enabled: editing ? editing.enabled : true,
        ...base,
      });
      toast.success(editing ? "已保存" : "已添加 MCP 服务器");
      if (!editing) setOpen(false);
      load();
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function refreshTools() {
    if (!editing) return;
    setRefreshing(true);
    try {
      const t = await api.refreshMcpServer(editing.id);
      setTools(t);
      toast.success(`发现 ${t.length} 个工具`);
      load();
    } catch (e) {
      toast.error("刷新失败：" + (e as Error).message);
    } finally {
      setRefreshing(false);
    }
  }

  async function removeServer(s: MCPServer) {
    try {
      await api.deleteMcpServer(s.id);
      toast.success(`已删除：${s.name}`);
      setPendingDelete(null);
      setOpen(false);
      load();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  }

  // 卡片上直接探测工具（不打开抽屉）：结果回填后重拉列表。
  async function probeTools(s: MCPServer) {
    setProbingId(s.id);
    try {
      const t = await api.refreshMcpServer(s.id);
      setProbeTimes((m) => ({ ...m, [s.id]: Date.now() }));
      toast.success(`${s.name}：发现 ${t.length} 个工具`);
      load();
    } catch (e) {
      toast.error("探测失败：" + (e as Error).message);
    } finally {
      setProbingId(null);
    }
  }

  // 一键打开某台服务器的工具列表（等同点卡片进抽屉后切到「工具」页）。
  function openTools(s: MCPServer) {
    openEdit(s);
    setTab("tools");
  }

  async function toggleEnabled(s: MCPServer) {
    try {
      await api.saveMcpServer({ ...s, enabled: !s.enabled });
      load();
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    }
  }

  // 可见性切换走乐观更新：只改这一条记录，不再整页 reload（否则每点一次
  // 复选框都会重拉全部服务器的授权，界面会闪）。
  async function toggleVisibility(serverId: number, agentId: string, agentName: string) {
    const before = visibility[serverId] ?? [];
    const on = before.includes(agentId);
    setVisibility((v) => ({
      ...v,
      [serverId]: on ? before.filter((id) => id !== agentId) : [...before, agentId],
    }));
    try {
      await api.toggleVisibility(agentId, "mcp", serverId, !on);
      toast.success(`${on ? "取消" : "授予"}「${agentName}」可见`);
    } catch (e) {
      setVisibility((v) => ({ ...v, [serverId]: before }));
      toast.error("操作失败：" + (e as Error).message);
    }
  }

  function renderForm() {
    return (
      <div className="grid gap-4 py-4">
        <div className="grid gap-2">
          <Label>传输方式</Label>
          <div className="flex gap-2">
            <Button
              type="button"
              variant={form.transport === "stdio" ? "default" : "outline"}
              onClick={() => setF({ transport: "stdio" })}
            >
              stdio（本地）
            </Button>
            <Button
              type="button"
              variant={form.transport === "http" ? "default" : "outline"}
              onClick={() => setF({ transport: "http" })}
            >
              http（远程）
            </Button>
            <Button
              type="button"
              variant={form.transport === "sse" ? "default" : "outline"}
              onClick={() => setF({ transport: "sse" })}
            >
              sse（旧版）
            </Button>
          </div>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="m-name">名称</Label>
          <Input
            id="m-name"
            placeholder="filesystem"
            value={form.name}
            onChange={(e) => setF({ name: e.target.value })}
          />
        </div>
        {form.transport === "stdio" ? (
          <>
            <div className="grid gap-2">
              <Label htmlFor="m-cmd">命令</Label>
              <Input
                id="m-cmd"
                className="font-mono"
                placeholder="npx"
                value={form.command}
                onChange={(e) => setF({ command: e.target.value })}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="m-args">参数（空格分隔）</Label>
              <Input
                id="m-args"
                className="font-mono"
                placeholder="-y @modelcontextprotocol/server-filesystem /data"
                value={form.args}
                onChange={(e) => setF({ args: e.target.value })}
              />
            </div>
          </>
        ) : (
          <div className="grid gap-2">
            <Label htmlFor="m-url">远程 URL</Label>
            <Input
              id="m-url"
              className="font-mono"
              placeholder="https://mcp.example.com/mcp"
              value={form.url}
              onChange={(e) => setF({ url: e.target.value })}
            />
            <label htmlFor="m-insecure" className="flex items-center gap-2 text-sm">
              <Checkbox
                id="m-insecure"
                checked={form.insecure}
                onCheckedChange={(v) => setF({ insecure: v === true })}
              />
              跳过 TLS 证书校验（自签证书）
            </label>
          </div>
        )}
        <div className="grid gap-2">
          <Label htmlFor="m-env">
            {form.transport !== "stdio"
              ? "请求头（每行 KEY=VALUE，如 Authorization=Bearer xxx）"
              : "环境变量（每行 KEY=VALUE）"}
          </Label>
          <Textarea
            id="m-env"
            className="font-mono"
            placeholder={form.transport !== "stdio" ? "Authorization=Bearer xxxx" : "API_KEY=xxxx\nFOO=bar"}
            value={form.env}
            onChange={(e) => setF({ env: e.target.value })}
          />
        </div>
      </div>
    );
  }

  function renderTools() {
    return (
      <div className="flex flex-col gap-3 py-4">
        <div className="flex items-center justify-between">
          <span className="text-muted-foreground text-sm">{tools.length} 个工具</span>
          <Button size="sm" variant="outline" disabled={refreshing} onClick={refreshTools}>
            <RefreshCwIcon className={refreshing ? "animate-spin" : ""} /> 刷新
          </Button>
        </div>
        {toolsLoading ? (
          <p className="text-muted-foreground text-sm">加载中…</p>
        ) : tools.length === 0 ? (
          <p className="text-muted-foreground text-sm">尚未发现工具，点击刷新重新获取。</p>
        ) : (
          <div className="flex flex-col divide-y">
            {tools.map((t) => (
              <div key={t.name} className="py-2.5">
                <code className="font-mono text-sm">{t.name}</code>
                {t.description && (
                  <p className="text-muted-foreground mt-0.5 text-xs leading-relaxed">{t.description}</p>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  return (
    <PageShell mode="scroll">
      <div className="flex flex-1 flex-col gap-4 md:gap-6">
        <PageHeader
          title="MCP"
          description={`外部 MCP 工具服务器 · 按 Agent 授权可见 · 共 ${servers.length} 台`}
          scope="GLOBAL"
          actions={
            agents.length > builtinAgents.length ? (
              <Button variant="outline" size="sm" onClick={() => setShowAllAgents((v) => !v)}>
                {showAllAgents ? "授权面板：只看内置 Agent" : `授权面板：显示全部 ${agents.length} 个 Agent`}
              </Button>
            ) : undefined
          }
        />

        {/* 服务器一般只有 1~3 台，4 列会把单卡压到 210px 左右，四行信息全挤在一起；
          与 tools / agents 页对齐成 3 列，超宽屏才放开第 4 列。 */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
          {servers.map((s) => (
            // Card 的高亮是 ring-1 ring-foreground/10，没有 border，写 hover:border-*
            // 永远不会生效，改成 ring 才有悬浮反馈。
            <Card key={s.id} className="hover:ring-primary/30 flex h-full flex-col gap-3 transition hover:shadow-sm">
              <CardHeader>
                <div className="flex items-center gap-2">
                  <ServerIcon className="text-muted-foreground size-4 shrink-0" />
                  <CardTitle className="truncate text-base">{s.name}</CardTitle>
                  <Badge variant="outline" className="uppercase">
                    {s.transport}
                  </Badge>
                  {s.tools && s.tools.length > 0 ? (
                    <Badge variant="secondary">已连接</Badge>
                  ) : (
                    <Badge variant="destructive">未连接</Badge>
                  )}
                  <div className="ml-auto flex items-center gap-2">
                    <Switch checked={s.enabled} onCheckedChange={() => toggleEnabled(s)} aria-label="启用" />
                    <Button
                      size="icon-sm"
                      variant="ghost"
                      aria-label={`删除 ${s.name}`}
                      className="text-muted-foreground hover:text-destructive"
                      onClick={() => setPendingDelete(s)}
                    >
                      <Trash2Icon className="size-4" />
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="grid gap-3">
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={
                      s.tools && s.tools.length > 0
                        ? "text-sm font-medium tabular-nums"
                        : "text-muted-foreground text-sm"
                    }
                  >
                    {s.tools && s.tools.length > 0 ? `${s.tools.length} 个工具` : "尚未发现工具"}
                  </span>
                  {probeTimes[s.id] && (
                    <span className="text-muted-foreground text-xs tabular-nums">
                      探测于 {fmtProbeTime(probeTimes[s.id])}
                    </span>
                  )}
                  <div className="flex shrink-0 items-center gap-1">
                    {s.tools && s.tools.length > 0 ? (
                      <Button size="sm" variant="ghost" onClick={() => openTools(s)}>
                        查看工具
                      </Button>
                    ) : (
                      <Button size="sm" variant="outline" disabled={probingId === s.id} onClick={() => probeTools(s)}>
                        <RefreshCwIcon className={probingId === s.id ? "size-3.5 animate-spin" : "size-3.5"} />
                        {probingId === s.id ? "探测中…" : "探测"}
                      </Button>
                    )}
                    <Button size="sm" variant="outline" onClick={() => openEdit(s)}>
                      配置
                    </Button>
                  </div>
                </div>
                {/* 授权区单独成块：它是这张卡里唯一需要逐个勾选的操作区，
                  和上面的只读信息混在一层时读不出边界。 */}
                <div className="grid gap-2 rounded-lg border border-border bg-muted/30 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className="text-muted-foreground text-xs font-medium"
                      title={s.tools && s.tools.length > 0 ? "服务已连接，可授权" : "服务未连接，请先探测成功后再授权"}
                    >
                      可见性 · 按 Agent 授权
                      {!(s.tools && s.tools.length > 0) && (
                        <span className="text-destructive ml-1">（未连接，不可授权）</span>
                      )}
                    </span>
                    <span className="text-muted-foreground text-xs tabular-nums">
                      {(visibility[s.id] ?? []).length} 已授权
                    </span>
                  </div>
                  <div className="grid grid-cols-2 gap-x-3 gap-y-2">
                    {visibleAgents.map((a) => (
                      <label
                        key={a.key}
                        htmlFor={`mcp-${s.id}-agent-${a.id}`}
                        className="flex items-center gap-2 text-sm"
                      >
                        <Checkbox
                          id={`mcp-${s.id}-agent-${a.id}`}
                          checked={(visibility[s.id] ?? []).includes(a.id)}
                          onCheckedChange={() => toggleVisibility(s.id, a.id, a.name)}
                          disabled={!(s.tools && s.tools.length > 0)}
                          title={
                            s.tools && s.tools.length > 0 ? undefined : "服务未连接，无法授权；请先在卡片上探测成功"
                          }
                        />
                        {a.name}
                      </label>
                    ))}
                    {visibleAgents.length === 0 && (
                      <span className="text-muted-foreground text-xs">暂无可授权的 Agent</span>
                    )}
                  </div>
                  {!showAllAgents && agents.length > builtinAgents.length && (
                    <p className="text-muted-foreground text-xs leading-relaxed">
                      已折叠 {agents.length - builtinAgents.length} 个运行期派生 Agent，用右上角切换展开。
                    </p>
                  )}
                </div>
              </CardContent>
            </Card>
          ))}
          {/* 添加卡排在末尾：它是最低频操作，放首位会把实体服务器挤到右侧，
            且大块虚线空卡抢走第一视觉落点。 */}
          <button
            type="button"
            onClick={openAdd}
            className="text-muted-foreground hover:text-foreground hover:border-primary/50 hover:bg-muted/40 flex min-h-[132px] flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-border transition"
          >
            <PlusIcon className="size-6" />
            <span className="text-sm">添加 MCP</span>
          </button>
        </div>

        <Sheet open={open} onOpenChange={setOpen}>
          <SheetContent side="right" className="w-full data-[side=right]:sm:max-w-lg">
            <SheetHeader>
              <SheetTitle>{editing ? editing.name : "添加 MCP 服务器"}</SheetTitle>
              <SheetDescription>stdio（本地起进程）或 http（远程 Streamable HTTP）</SheetDescription>
            </SheetHeader>

            {editing ? (
              <Tabs
                value={tab}
                onValueChange={(v) => setTab(v as "config" | "tools")}
                className="flex min-h-0 flex-1 flex-col px-4"
              >
                <TabsList>
                  <TabsTrigger value="config">配置</TabsTrigger>
                  <TabsTrigger value="tools">工具列表{tools.length ? `（${tools.length}）` : ""}</TabsTrigger>
                </TabsList>
                <TabsContent value="config" className="min-h-0 flex-1 overflow-y-auto">
                  {renderForm()}
                  <div className="flex gap-2 pt-2 pb-6">
                    <Button onClick={saveForm} disabled={saving}>
                      保存
                    </Button>
                  </div>
                </TabsContent>
                <TabsContent value="tools" className="min-h-0 flex-1 overflow-y-auto">
                  {renderTools()}
                </TabsContent>
              </Tabs>
            ) : (
              <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-4">
                {renderForm()}
                <div className="pt-2 pb-6">
                  <Button onClick={saveForm} disabled={saving}>
                    <PlusIcon /> 添加
                  </Button>
                </div>
              </div>
            )}
          </SheetContent>
        </Sheet>

        <AlertDialog open={!!pendingDelete} onOpenChange={(o) => !o && setPendingDelete(null)}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>删除 MCP 服务器「{pendingDelete?.name}」？</AlertDialogTitle>
              <AlertDialogDescription>
                将同时移除它的工具清单与全部 Agent 授权；使用该服务器工具的 Agent 会立即失去这些工具。此操作不可撤销。
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>取消</AlertDialogCancel>
              <AlertDialogAction
                className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
                onClick={(e) => {
                  e.preventDefault();
                  if (pendingDelete) void removeServer(pendingDelete);
                }}
              >
                删除
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </div>
    </PageShell>
  );
}

// fmtProbeTime 把探测时刻压成 HH:MM:SS；跨天时带上日期，避免"昨天探测"被误读成刚探测。
function fmtProbeTime(ms: number): string {
  const d = new Date(ms);
  const hhmmss = d.toLocaleTimeString("zh-CN", { hour12: false });
  const today = new Date();
  const sameDay =
    d.getFullYear() === today.getFullYear() && d.getMonth() === today.getMonth() && d.getDate() === today.getDate();
  return sameDay ? hhmmss : `${d.getMonth() + 1}/${d.getDate()} ${hhmmss}`;
}
