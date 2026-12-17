"use client";

import * as React from "react";

import { PlayIcon, PlusIcon, RotateCcwIcon, SaveIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { CommandsTab } from "@/components/tool-tabs/commands-tab";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Agent, Tool, ToolStat } from "@/lib/types";

// Traffic tools are host tools gated by the global 流量捕获 switch: bindable, but
// only usable when capture is on. Keep in sync with traffic.SeedToolMetas.
const TRAFFIC_TOOL_KEYS = new Set(["traffic_search", "traffic_get"]);

// ---- 职能分组（纯展示层） ----
// 工具表里 system 行来自五个互不相同的来源（领域执行 / 编排 / 平台 / 流量 / 目标管控），
// 平铺在同一个网格里只能靠「系统」一个徽标区分，找工具时看不出体系。这里按【人怎么理解
// 一轮渗透作业】重新分组，而不是按代码位置分组：看清目标 → 动手验证 → 写回图谱 →
// 跨任务调度 → 改平台自身。
//
// 分类的单一事实源在 Go 侧 internal/norma/tool/category.go，由 /api/tools 的 group
// 字段下发；这里的表只做兜底：老接口没带 group、或 key 是用户自定义工具 / 尚未发版的
// 新工具时，仍能归入正确分组。两者都缺失时落到「未归类」，不会隐藏任何工具。
type ToolGroupId = "recon" | "execute" | "record" | "orchestrate" | "platform" | "other";

const TOOL_GROUPS: { id: ToolGroupId; title: string; hint: string }[] = [
  { id: "recon", title: "感知与侦察", hint: "看清目标：资产清单、攻击面图谱、跨 work 回看、被动情报" },
  {
    id: "execute",
    title: "执行与验证",
    hint: "动手打并给出确定性判定：原生请求、登录态、后台作业、扫描解析、差分复核",
  },
  { id: "record", title: "记录与上报", hint: "写回图谱：漏洞、事实、目标与约束、意图与纠偏" },
  { id: "orchestrate", title: "编排与调度", hint: "跨任务：起停任务、看任务图、派发与收敛、证据绑定" },
  { id: "platform", title: "平台操作", hint: "改平台自身：技能、自定义工具、MCP、按 host 删资产" },
  {
    id: "other",
    title: "未归类",
    hint: "Go 分类表和前端兜底表都没有归档的工具（新工具请补 internal/norma/tool/category.go）",
  },
];

const TOOL_GROUP_BY_KEY: Record<string, ToolGroupId> = {
  // 感知与侦察
  list_assets: "recon",
  list_companies: "recon",
  add_company_scope: "recon",
  list_untested_assets: "recon",
  graph_overview: "recon",
  expand_digest: "recon",
  node_detail: "recon",
  list_facts: "recon",
  list_findings: "recon",
  list_goals: "recon",
  get_worker_output: "recon",
  get_worker_trace: "recon",
  search_all_worker_traces: "recon",
  passive_recon: "recon",
  takeover_check: "recon",
  js_audit: "recon",
  traffic_search: "recon",
  traffic_get: "recon",
  get_finding_retest_context: "recon",
  kb_search: "recon",
  subdomain_enum: "recon",
  recall_memory: "recon",
  // 执行与验证
  http_request: "execute",
  session_login: "execute",
  session_list: "execute",
  session_logout: "execute",
  job_start: "execute",
  job_status: "execute",
  job_output: "execute",
  job_stop: "execute",
  scan_with_nuclei: "execute",
  nuclei_parse: "execute",
  race_burst: "execute",
  verify_control_differential: "execute",
  replay_finding_evidence: "execute",
  scan_sensitive_data: "execute",
  poc_scaffold: "execute",
  read_output: "execute",
  login_check: "execute",
  waf_probe: "execute",
  import_scan: "execute",
  // 记录与上报
  report_finding: "record",
  record_fact: "record",
  record_review_verdict: "record",
  insert_assets: "record",
  add_hint: "record",
  add_intent: "record",
  add_task_scope: "record",
  set_goals: "record",
  set_constraints: "record",
  goal_met: "record",
  prove_goal: "record",
  kill_work: "record",
  steer_work: "record",
  record_finding_retest_result: "record",
  record_memory: "record",
  // 编排与调度
  // 注意 *_task_* 这批是「跨任务视角」工具（可指定 task_id 操作别人），与本任务视角的
  // add_hint / get_worker_trace / search_all_worker_traces 是两个不同的工具，
  // 不能因为名字像就合并归类。
  list_tasks: "orchestrate",
  list_llm_profiles: "orchestrate",
  spawn_task: "orchestrate",
  pause_task: "orchestrate",
  get_task_graph: "orchestrate",
  list_task_findings: "orchestrate",
  get_task_node_detail: "orchestrate",
  update_finding_report: "orchestrate",
  finding_report_context: "orchestrate",
  get_finding_traffic: "orchestrate",
  bind_finding_traffic: "orchestrate",
  add_task_hint: "orchestrate",
  get_task_worker_trace: "orchestrate",
  list_task_worker_traces: "orchestrate",
  search_task_worker_traces: "orchestrate",
  // 平台操作
  create_skill: "platform",
  update_skill_file: "platform",
  create_custom_tool: "platform",
  update_custom_tool: "platform",
  create_mcp: "platform",
  update_mcp: "platform",
  delete_assets_by_host: "platform",
};

function groupOf(key: string, fromServer?: string): ToolGroupId {
  // 用 || 而不是 ??：服务端对未知 key 返回空字符串 ""，?? 不会回退到兜底表，
  // 会让本来能归类的工具掉进「未归类」。空串必须当成「没给」。
  // biome-ignore lint/nursery/useNullishCoalescing: 空串必须回退到兜底表，?? 只判断 null/undefined 会破坏分类
  const group = fromServer || TOOL_GROUP_BY_KEY[key];
  return group === "recon" ||
    group === "execute" ||
    group === "record" ||
    group === "orchestrate" ||
    group === "platform"
    ? group
    : "other";
}

// 矩阵列的固定顺序：内置角色按「规划 → 执行 → 编排 → 专用」排，未知角色追加在末尾。
// reporter 是漏洞上报专用角色（绑 bind_finding_traffic），retester 是漏洞复测专用角色
// （db.FindingRetestAgentKey，只绑两个复测工具）。
const BUILTIN_AGENT_ORDER = ["mainagent", "planner", "worker", "auto", "pentest", "reporter", "retester", "goals"];

// paramRows flattens schema.properties into an ordered row list for editing.
// name/type/required are read-only (welded to the Go handler); description/default
// are editable. Non-scalar params (array/object) can't carry an editable default.
// parentKey is set for rows that live inside an array param's items.properties.
type ParamRow = {
  name: string;
  type: string;
  required: boolean;
  description: string;
  defaultStr: string; // "" = no default declared
  scalar: boolean;
  parentKey?: string; // set when this is a sub-field of an array param's items
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function toRows(schema: Record<string, any>): ParamRow[] {
  const props = (schema?.properties ?? {}) as Record<string, Record<string, unknown>>;
  const required = new Set<string>((schema?.required as string[]) ?? []);
  const rows: ParamRow[] = [];
  for (const [name, p] of Object.entries(props)) {
    const type = String(p?.type ?? "");
    const hasDefault = p != null && "default" in p && (p as Record<string, unknown>).default != null;
    rows.push({
      name,
      type,
      required: required.has(name),
      description: String(p?.description ?? ""),
      defaultStr: hasDefault ? String((p as Record<string, unknown>).default) : "",
      scalar: ["string", "integer", "number", "boolean"].includes(type),
    });
    // Expand items.properties for array params so sub-fields are editable.
    if (type === "array") {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const itemProps = (p as any)?.items?.properties as Record<string, Record<string, unknown>> | undefined;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const itemRequired = new Set<string>(((p as any)?.items?.required as string[]) ?? []);
      if (itemProps) {
        for (const [subName, subP] of Object.entries(itemProps)) {
          const subType = String((subP as Record<string, unknown>)?.type ?? "");
          const subHasDefault = subP != null && "default" in subP && subP.default != null;
          rows.push({
            name: subName,
            type: subType,
            required: itemRequired.has(subName),
            description: String(subP?.description ?? ""),
            defaultStr: subHasDefault ? String(subP.default) : "",
            scalar: ["string", "integer", "number", "boolean"].includes(subType),
            parentKey: name,
          });
        }
      }
    }
  }
  return rows;
}

// coerceDefault turns the edited default string back into a typed JSON value, or
// undefined to drop the "default" key entirely.
function coerceDefault(type: string, raw: string): unknown {
  const s = raw.trim();
  if (s === "") return undefined;
  if (type === "integer" || type === "number") {
    const n = Number(s);
    return Number.isNaN(n) ? undefined : n;
  }
  if (type === "boolean") return s === "true";
  return raw;
}

// applyRows writes edited rows back into a deep-copied schema (structure untouched).
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function applyRows(schema: Record<string, any>, rows: ParamRow[]): Record<string, any> {
  const next = structuredClone(schema ?? {});
  const props = (next.properties ?? {}) as Record<string, Record<string, unknown>>;
  for (const r of rows) {
    if (r.parentKey) {
      // Sub-field of an array param's items.properties
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const parent = props[r.parentKey] as any;
      const subP = parent?.items?.properties?.[r.name] as Record<string, unknown> | undefined;
      if (!subP) continue;
      subP.description = r.description;
      if (r.scalar) {
        const dv = coerceDefault(r.type, r.defaultStr);
        if (dv === undefined) delete subP.default;
        else subP.default = dv;
      }
    } else {
      const p = props[r.name];
      if (!p) continue;
      p.description = r.description;
      if (r.scalar) {
        const dv = coerceDefault(r.type, r.defaultStr);
        if (dv === undefined) delete p.default;
        else p.default = dv;
      }
    }
  }
  return next;
}

// ToolEditor is the full edit form for one tool, rendered inside the drawer.
function ToolEditor({
  tool,
  agents,
  captureOn,
  onSaved,
  onClose,
}: {
  tool: Tool;
  agents: Agent[];
  captureOn: boolean;
  onSaved: () => void;
  onClose: () => void;
}) {
  // traffic tools can't be bound/enabled until the global 流量捕获 switch is on.
  const trafficGated = TRAFFIC_TOOL_KEYS.has(tool.key) && !captureOn;
  const [description, setDescription] = React.useState(tool.description);
  const [bound, setBound] = React.useState<string[]>(tool.agents);
  const [enabled, setEnabled] = React.useState(tool.enabled);
  const [deferred, setDeferred] = React.useState(!!tool.deferred);
  const [rows, setRows] = React.useState<ParamRow[]>(() => toRows(tool.schema));
  const [saving, setSaving] = React.useState(false);

  const setRow = (i: number, patch: Partial<ParamRow>) =>
    setRows((rs) => rs.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const toggleAgent = (k: string) => setBound((b) => (b.includes(k) ? b.filter((x) => x !== k) : [...b, k]));

  async function save() {
    setSaving(true);
    try {
      await api.saveTool(tool.key, {
        description,
        schema: applyRows(tool.schema, rows),
        agents: bound,
        enabled,
        deferred,
      });
      toast.success(`已保存工具「${tool.key}」`);
      onSaved();
      onClose();
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }
  async function reset() {
    try {
      await api.resetTool(tool.key);
      toast.success(`已恢复「${tool.key}」为代码默认`);
      onSaved();
      onClose();
    } catch (e) {
      toast.error("恢复失败：" + (e as Error).message);
    }
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4">
        {trafficGated && (
          <div className="border-amber-500/40 bg-amber-500/10 text-muted-foreground rounded-md border px-3 py-2 text-xs">
            该工具依赖<b>流量捕获</b>。请先在「系统配置」开启流量捕获，才能绑定给 Agent 并启用。
          </div>
        )}
        {/* binding + switch */}
        <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
          <div className="grid gap-1.5">
            <Label className="text-muted-foreground text-xs">绑定 Agent（决定该工具给哪些 Agent）</Label>
            <div className="flex flex-wrap gap-3">
              {agents.map((ag) => (
                <label key={ag.key} htmlFor={`ta-agent-${ag.key}`} className="flex items-center gap-2 text-sm">
                  <Checkbox
                    id={`ta-agent-${ag.key}`}
                    checked={bound.includes(ag.key)}
                    disabled={trafficGated}
                    onCheckedChange={() => toggleAgent(ag.key)}
                  />
                  {ag.name}
                  <span className="text-muted-foreground font-mono text-xs">{ag.key}</span>
                </label>
              ))}
              {agents.length === 0 && <span className="text-muted-foreground text-xs">（无 Agent）</span>}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Switch checked={enabled} onCheckedChange={setEnabled} id={`en-${tool.key}`} />
            <Label htmlFor={`en-${tool.key}`} className="text-sm">
              启用
            </Label>
          </div>
          <div className="flex items-center gap-2">
            <Switch checked={deferred} onCheckedChange={setDeferred} id={`def-${tool.key}`} />
            <Label htmlFor={`def-${tool.key}`} className="text-sm">
              deferred
            </Label>
            <span className="text-muted-foreground text-xs">
              （开启后从模型工具清单剥离 schema，改用 SearchExtraTools / ExecuteExtraTool 按需加载）
            </span>
          </div>
        </div>

        {/* description */}
        <div className="grid gap-1.5">
          <Label className="text-muted-foreground text-xs">工具描述（发送给模型）</Label>
          <Textarea
            className="font-mono text-xs"
            rows={6}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </div>

        {/* params */}
        <div className="grid gap-2">
          <Label className="text-muted-foreground text-xs">参数（名称 / 类型 / 必填只读；描述与默认值可改）</Label>
          {rows.length === 0 && <span className="text-muted-foreground text-xs">（无参数）</span>}
          {rows.map((r, i) => (
            <div
              key={(r.parentKey ?? "") + "." + r.name}
              className={
                r.parentKey ? "border-l-2 border-muted ml-3 pl-3 grid gap-2 py-2" : "grid gap-2 rounded-md border p-3"
              }
            >
              <div className="flex flex-wrap items-center gap-2">
                {r.parentKey && <span className="text-muted-foreground font-mono text-[12px]">↳</span>}
                <span className="font-mono text-sm">{r.name}</span>
                <Badge variant="secondary" className="px-1.5 py-0 text-[12px]">
                  {r.type || "?"}
                </Badge>
                {r.required && (
                  <Badge variant="outline" className="px-1.5 py-0 text-[12px]">
                    必填
                  </Badge>
                )}
                {r.parentKey && <span className="text-muted-foreground text-[12px]">items 子字段</span>}
              </div>
              <div className="grid gap-2">
                <div className="grid gap-1">
                  <Label className="text-muted-foreground text-[12px]">描述</Label>
                  <Input
                    className="text-xs"
                    value={r.description}
                    onChange={(e) => setRow(i, { description: e.target.value })}
                  />
                </div>
                <div className="grid gap-1">
                  <Label className="text-muted-foreground text-[12px]">默认值</Label>
                  <Input
                    className="text-xs"
                    placeholder={r.scalar ? "（空=无默认）" : "仅标量支持"}
                    disabled={!r.scalar}
                    value={r.defaultStr}
                    onChange={(e) => setRow(i, { defaultStr: e.target.value })}
                  />
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      <Separator className="mt-4" />
      <div className="flex flex-wrap gap-2 p-4">
        <Button size="sm" onClick={save} disabled={saving}>
          <SaveIcon /> 保存
        </Button>
        <Button size="sm" variant="outline" onClick={reset}>
          <RotateCcwIcon /> 恢复默认
        </Button>
      </div>
    </div>
  );
}

// ToolGridCard is one clickable tile in the catalog grid.
function ToolGridCard({ tool, onClick }: { tool: Tool; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="hover:border-primary/50 hover:bg-muted/40 focus-visible:ring-ring flex flex-col gap-2 rounded-lg border p-4 text-left transition-colors focus-visible:ring-2 focus-visible:outline-none"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-sm font-medium">{tool.key}</span>
        {tool.system ? (
          <Badge variant="secondary" className="px-1.5 py-0 text-[12px]">
            系统
          </Badge>
        ) : (
          <Badge variant="outline" className="px-1.5 py-0 text-[12px]">
            自定义·{tool.kind}
          </Badge>
        )}
        {tool.deferred && (
          <Badge variant="outline" className="px-1.5 py-0 text-[12px]">
            deferred
          </Badge>
        )}
        {!tool.enabled && (
          <Badge variant="outline" className="text-destructive px-1.5 py-0 text-[12px]">
            已停用
          </Badge>
        )}
        <Badge
          variant="secondary"
          className="ml-auto px-1.5 py-0 text-[12px] tabular-nums"
          title={`累计调用 ${tool.calls ?? 0} 次`}
        >
          调用 {tool.calls ?? 0}
        </Badge>
      </div>
      <p className="text-muted-foreground line-clamp-2 h-8 text-xs leading-4">{tool.description || "（无描述）"}</p>
      <div className="mt-auto flex flex-wrap gap-1 pt-1">
        {tool.agents.length === 0 && <span className="text-muted-foreground text-[12px]">（未绑定 Agent）</span>}
        {tool.agents.map((a) => (
          <Badge key={a} variant="outline" className="px-1.5 py-0 text-[12px]">
            {a}
          </Badge>
        ))}
      </div>
    </button>
  );
}

// ToolMatrix 回答「谁有什么」——69 个工具 × 6 个 agent 的绑定关系原来只挂在单卡
// 徽标上，想知道 worker 的完整工具面得翻完所有卡片、逐张点开抽屉。矩阵把这件事变成
// 一眼：行是工具（按职能分组），列是 agent，实心点=已绑定。点击任意行仍打开抽屉改绑定。
// 列固定为内置角色（即使某列全空也是信息：说明该角色没有领域工具），未知角色追加在末尾。
function ToolMatrix({ tools, agentKeys, onOpen }: { tools: Tool[]; agentKeys: string[]; onOpen: (t: Tool) => void }) {
  const groups = TOOL_GROUPS.map((g) => ({
    ...g,
    items: tools.filter((t) => groupOf(t.key, t.group) === g.id),
  })).filter((g) => g.items.length > 0);

  const boundCount = (agentKey: string) => tools.filter((t) => t.agents.includes(agentKey)).length;

  return (
    <div className="max-h-[70vh] overflow-auto rounded-lg border">
      <table className="w-full border-collapse text-xs">
        <thead className="bg-muted/60 sticky top-0 z-10">
          <tr>
            <th className="bg-muted/60 sticky left-0 z-20 px-3 py-2 text-left font-medium">工具</th>
            {agentKeys.map((k) => (
              <th
                key={k}
                className="px-2 py-2 text-center font-medium whitespace-nowrap"
                title={`${k} 绑定 ${boundCount(k)} 个工具`}
              >
                <div>{k}</div>
                <div className="text-muted-foreground text-[12px] font-normal tabular-nums">{boundCount(k)}</div>
              </th>
            ))}
            <th className="px-2 py-2 text-right font-medium">调用</th>
          </tr>
        </thead>
        <tbody>
          {groups.map((g) => (
            <React.Fragment key={g.id}>
              <tr className="bg-muted/30 border-t">
                <td colSpan={agentKeys.length + 2} className="px-3 py-1.5 text-[12px] font-medium">
                  {g.title}
                  <span className="text-muted-foreground ml-1.5 font-normal">
                    · {g.items.length} 个 · {g.hint}
                  </span>
                </td>
              </tr>
              {g.items.map((t) => (
                <tr
                  key={t.key}
                  onClick={() => onOpen(t)}
                  className="hover:bg-muted/40 focus-visible:ring-ring cursor-pointer border-t focus-visible:ring-2 focus-visible:outline-none"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      onOpen(t);
                    }
                  }}
                >
                  <td className="px-3 py-1.5 whitespace-nowrap">
                    <span className="font-mono">{t.key}</span>
                    {t.deferred && (
                      <Badge variant="outline" className="ml-1.5 px-1 py-0 text-[12px]">
                        deferred
                      </Badge>
                    )}
                    {!t.enabled && (
                      <Badge variant="outline" className="text-destructive ml-1.5 px-1 py-0 text-[12px]">
                        停用
                      </Badge>
                    )}
                    {t.agents.length === 0 && <span className="text-muted-foreground ml-1.5 text-[12px]">未绑定</span>}
                  </td>
                  {agentKeys.map((k) => (
                    <td key={k} className="px-2 py-1.5 text-center">
                      {t.agents.includes(k) ? (
                        <span role="img" className="text-primary" aria-label="已绑定">
                          ●
                        </span>
                      ) : (
                        <span role="img" className="text-muted-foreground/30" aria-label="未绑定">
                          –
                        </span>
                      )}
                    </td>
                  ))}
                  <td className="text-muted-foreground px-2 py-1.5 text-right tabular-nums">{t.calls ?? 0}</td>
                </tr>
              ))}
            </React.Fragment>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ToolErrorStatsCard 把命令记录里的按工具错误聚合搬到工具页——deferred / 绑定 / 启停
// 这些决策都在本页做，误调用率却在另一个页面，审工具面时看不到后果。rate 是原始错误率：
// 含 Guard 拦截与环境超时，所以高率是「去查 detail」的线索，不是「模型选错工具」的判决。
// 工具名走 harness 口径（Bash / ExecuteExtraTool 等），与 catalog key 不是一回事，
// 因此独立成表，不硬塞进卡片徽标——否则 deferred 的 27% 会被摊到无关的工具上。
function ToolErrorStatsCard({ stats }: { stats: ToolStat[] }) {
  const sorted = React.useMemo(
    () => [...stats].sort((a, b) => b.rate - a.rate || b.errors - a.errors || a.tool.localeCompare(b.tool)),
    [stats],
  );
  const totalCalls = stats.reduce((s, x) => s + x.total, 0);
  const totalErrors = stats.reduce((s, x) => s + x.errors, 0);
  const overall = totalCalls ? Math.round((totalErrors / totalCalls) * 1000) / 10 : 0;

  return (
    <Card>
      <CardHeader>
        <CardTitle>工具误调用率</CardTitle>
        <CardDescription>
          按工具名聚合命令记录，按原始错误率降序。错误含 Guard 拦截与环境超时——这是观测信号，
          不是「模型选错工具」的判定；要看具体错误性质，请到「命令记录」按工具筛选查 detail。 deferred 工具走
          ExecuteExtraTool 执行，其错误也归在该行。
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        <div className="flex flex-wrap gap-6">
          <div>
            <div className="text-muted-foreground text-xs">总调用</div>
            <div className="text-lg font-semibold tabular-nums">{totalCalls}</div>
          </div>
          <div>
            <div className="text-muted-foreground text-xs">错误</div>
            <div className="text-lg font-semibold tabular-nums">{totalErrors}</div>
          </div>
          <div>
            <div className="text-muted-foreground text-xs">原始错误率</div>
            <div className="text-lg font-semibold tabular-nums">{overall}%</div>
          </div>
        </div>
        <div className="max-h-[64vh] overflow-auto rounded-lg border">
          <table className="w-full border-collapse text-xs">
            <thead className="bg-muted/60 sticky top-0 z-10">
              <tr>
                <th className="px-3 py-2 text-left font-medium">工具</th>
                <th className="px-2 py-2 text-right font-medium">调用</th>
                <th className="px-2 py-2 text-right font-medium">错误</th>
                <th className="px-2 py-2 text-right font-medium">误调用率</th>
              </tr>
            </thead>
            <tbody>
              {sorted.length === 0 ? (
                <tr>
                  <td colSpan={4} className="text-muted-foreground py-6 text-center">
                    （暂无工具调用记录）
                  </td>
                </tr>
              ) : (
                sorted.map((s) => (
                  <tr key={s.tool} className="border-t hover:bg-muted/40">
                    <td className="px-3 py-1.5 font-mono">{s.tool}</td>
                    <td className="px-2 py-1.5 text-right tabular-nums">{s.total}</td>
                    <td className="px-2 py-1.5 text-right tabular-nums">{s.errors}</td>
                    <td
                      className={`px-2 py-1.5 text-right font-medium tabular-nums ${
                        s.rate >= 10 ? "text-destructive" : ""
                      }`}
                    >
                      {s.rate}%
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </CardContent>
    </Card>
  );
}

export default function ToolsPage() {
  // 受控页签：原 /function/commands 跳转到 /system/tools#commands 时自动落到「工具执行」。
  const [tab, setTab] = React.useState("system");
  React.useEffect(() => {
    const applyHash = () => {
      const hash = window.location.hash.slice(1);
      if (["system", "matrix", "errors", "custom", "commands"].includes(hash)) setTab(hash);
    };
    applyHash();
    window.addEventListener("hashchange", applyHash);
    return () => window.removeEventListener("hashchange", applyHash);
  }, []);

  // 页签写回 hash，刷新不丢当前页签。
  const changeTab = React.useCallback((next: string) => {
    setTab(next);
    if (typeof window !== "undefined") {
      window.history.replaceState(null, "", `${window.location.pathname}#${next}`);
    }
  }, []);

  const [tools, setTools] = React.useState<Tool[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [captureOn, setCaptureOn] = React.useState(false);
  const [selectedKey, setSelectedKey] = React.useState<string | null>(null);
  const [customEdit, setCustomEdit] = React.useState<Tool | "new" | null>(null);
  // 误调用率与工具目录共用一次 reload：保存工具绑定后统计口径不变，但重拉一次
  // 保证新增的调用立刻反映出来；失败时只清空该分区，不影响工具列表。
  const [stats, setStats] = React.useState<ToolStat[]>([]);

  const reload = React.useCallback(() => {
    api
      .tools()
      .then(setTools)
      .catch(() => setTools([]));
    api
      .commandStats()
      .then((r) => setStats(r.stats ?? []))
      .catch(() => setStats([]));
  }, []);
  React.useEffect(() => {
    reload();
    api
      .agents()
      .then(setAgents)
      .catch(() => {
        // 仅用于「绑定 Agent」勾选列表，失败时该分区为空，不影响工具本身。
      });
    api
      .settings()
      .then((s) => setCaptureOn(!!s.traffic_capture))
      .catch(() => {
        // 拿不到流量捕获开关时按关闭处理（流量类工具置灰，属保守退化）。
      });
  }, [reload]);

  const [query, setQuery] = React.useState("");
  // unusedOnly：只看「累计 0 调用」的工具。工具面收敛时先看这里——0 调用意味着
  // 这个工具在真实任务里从未被模型选中过，要么能力有别的等价路径（可以标
  // deferred 收掉 schema），要么是代码已删的残留行。系统工具与自定义工具分开计数，
  // 因为两者能采取的动作不同（前者可 defer/解绑，后者可直接删）。
  const [unusedOnly, setUnusedOnly] = React.useState(false);
  // sortMode：默认按后端返回序（注册顺序），但审工具面时最常问的是「谁用得最多、
  // 谁一次都没被选中」——调用次数排序把这两个问题变成一次视线移动，不必逐卡扫
  // 右上角徽标。同次数回落 key 字典序，保证刷新/重排后顺序稳定（Array.sort 稳定，
  // 但显式 tie-break 让「同次数卡片」也不会因后端返回序抖动而换位）。
  const [sortMode, setSortMode] = React.useState<"default" | "calls_desc" | "calls_asc">("default");

  const selected = tools.find((t) => t.key === selectedKey) ?? null;
  const matchTool = React.useCallback(
    (t: Tool) => {
      if (unusedOnly && (t.calls ?? 0) > 0) return false;
      const q = query.trim().toLowerCase();
      if (!q) return true;
      return (
        t.key.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        t.agents.some((a) => a.toLowerCase().includes(q))
      );
    },
    [query, unusedOnly],
  );
  const unusedSystemCount = tools.filter((t) => t.system && !t.calls).length;
  const unusedCustomCount = tools.filter((t) => !t.system && !t.calls).length;
  const sortTools = React.useCallback(
    (list: Tool[]) => {
      if (sortMode === "default") return list;
      const dir = sortMode === "calls_desc" ? -1 : 1;
      return [...list].sort((a, b) => {
        const d = ((a.calls ?? 0) - (b.calls ?? 0)) * dir;
        return d !== 0 ? d : a.key.localeCompare(b.key);
      });
    },
    [sortMode],
  );
  const systemTools = sortTools(tools.filter((t) => t.system && matchTool(t)));
  const customTools = sortTools(tools.filter((t) => !t.system && matchTool(t)));
  const allSystemCount = tools.filter((t) => t.system).length;
  const allCustomCount = tools.filter((t) => !t.system).length;
  // 系统工具按职能分组；排序只在组内生效（跨组排序会把同一职能的工具打散到网格各处，
  // 反而更难找）。筛选后变空的组直接不渲染，避免留下一排「0 个」的空标题。
  const groupedSystem = TOOL_GROUPS.map((g) => ({
    ...g,
    items: sortTools(systemTools.filter((t) => groupOf(t.key, t.group) === g.id)),
  })).filter((g) => g.items.length > 0);
  // 矩阵列：内置角色固定顺序在前（空列也是信息），数据里出现的自定义角色排在后面。
  const matrixAgentKeys = React.useMemo(() => {
    const seen = new Set<string>();
    for (const t of tools) for (const a of t.agents) seen.add(a);
    const extra = [...seen].filter((k) => !BUILTIN_AGENT_ORDER.includes(k)).sort();
    return [...BUILTIN_AGENT_ORDER, ...extra];
  }, [tools]);
  // clicking a built-in tool opens the binding drawer; a custom tool opens its full editor.
  const openTool = (t: Tool) => (t.system ? setSelectedKey(t.key) : setCustomEdit(t));

  return (
    <PageShell mode="scroll">
      <div className="flex flex-1 flex-col gap-4 md:gap-6">
        <PageHeader
          title="工具"
          description="系统工具的描述/绑定，以及自定义工具(command/script/http)"
          scope="GLOBAL"
          actions={
            <div className="flex items-center gap-2">
              <Button
                variant={unusedOnly ? "secondary" : "outline"}
                size="sm"
                className="h-8 text-xs"
                onClick={() => setUnusedOnly((v) => !v)}
                title="只看累计 0 调用的工具：0 调用 = 真实任务里从未被模型选中，可标 deferred 收掉 schema，或确认是残留行后删除"
              >
                未调用 {unusedSystemCount + unusedCustomCount}
              </Button>
              <div className="relative w-64">
                <SearchIcon className="text-muted-foreground absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2" />
                <Input
                  className="h-8 pl-8 text-sm"
                  placeholder="搜索工具名、描述、Agent…"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </div>
              <Select value={sortMode} onValueChange={(v) => setSortMode(v as "default" | "calls_desc" | "calls_asc")}>
                <SelectTrigger
                  className="h-8 w-[104px] text-xs"
                  title="按累计调用次数排序（数据来自 tool_usage，与卡片右上角徽标同源）"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="default">默认顺序</SelectItem>
                  <SelectItem value="calls_desc">调用最多</SelectItem>
                  <SelectItem value="calls_asc">调用最少</SelectItem>
                </SelectContent>
              </Select>
            </div>
          }
        />

        <Tabs value={tab} onValueChange={changeTab}>
          <TabsList>
            <TabsTrigger value="system">系统工具</TabsTrigger>
            <TabsTrigger value="matrix">Agent 绑定</TabsTrigger>
            <TabsTrigger value="errors">误调用率</TabsTrigger>
            <TabsTrigger value="custom">自定义工具</TabsTrigger>
            <TabsTrigger value="commands">工具执行</TabsTrigger>
          </TabsList>

          <TabsContent value="system">
            <Card>
              <CardHeader>
                <CardTitle>系统工具</CardTitle>
                <CardDescription>
                  {query.trim() || unusedOnly
                    ? `${systemTools.length} / ${allSystemCount} 个匹配 · 按职能分组 · 点击卡片编辑描述、参数默认值与 Agent 绑定`
                    : `共 ${allSystemCount} 个，分 ${groupedSystem.length} 组 · 点击卡片编辑描述、参数默认值与 Agent 绑定`}
                </CardDescription>
              </CardHeader>
              <CardContent className="grid gap-5">
                {groupedSystem.length === 0 ? (
                  <p className="text-muted-foreground py-6 text-center text-sm">
                    {query.trim() || unusedOnly ? "没有匹配的系统工具" : "（暂无系统工具，等待后端 seed）"}
                  </p>
                ) : (
                  groupedSystem.map((g) => (
                    <section key={g.id} className="grid gap-2.5">
                      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                        <h3 className="text-sm font-medium">{g.title}</h3>
                        <span className="text-muted-foreground text-xs tabular-nums">{g.items.length} 个</span>
                        <span className="text-muted-foreground text-[12px]">{g.hint}</span>
                      </div>
                      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                        {g.items.map((t) => (
                          <ToolGridCard key={t.key} tool={t} onClick={() => openTool(t)} />
                        ))}
                      </div>
                    </section>
                  ))
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="matrix">
            <Card>
              <CardHeader>
                <CardTitle>Agent 绑定矩阵</CardTitle>
                <CardDescription>
                  行=工具（按职能分组），列=Agent，实心点=已绑定。列头数字是该 Agent
                  绑定的工具数；点击任意行打开抽屉改绑定。
                </CardDescription>
              </CardHeader>
              <CardContent>
                <ToolMatrix tools={systemTools} agentKeys={matrixAgentKeys} onOpen={openTool} />
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="custom">
            <Card>
              <CardHeader>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <CardTitle>自定义工具</CardTitle>
                    <CardDescription>
                      {query.trim()
                        ? `shell/command/script/http，${customTools.length} / ${allCustomCount} 个匹配，点击卡片编辑`
                        : `shell(bash 声明) / command(命令) / script(Python) / http(API)，共 ${allCustomCount} 个，点击卡片编辑`}
                    </CardDescription>
                  </div>
                  <Button size="sm" onClick={() => setCustomEdit("new")}>
                    <PlusIcon /> 新建自定义工具
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                {customTools.length === 0 ? (
                  <p className="text-muted-foreground py-6 text-center text-sm">
                    {query.trim() ? "没有匹配的自定义工具" : "（暂无自定义工具，点击右上角「新建自定义工具」）"}
                  </p>
                ) : (
                  <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    {customTools.map((t) => (
                      <ToolGridCard key={t.key} tool={t} onClick={() => openTool(t)} />
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="errors">
            <ToolErrorStatsCard stats={stats} />
          </TabsContent>

          <TabsContent value="commands">
            <CommandsTab embedded />
          </TabsContent>
        </Tabs>

        <Sheet open={!!selected} onOpenChange={(o) => !o && setSelectedKey(null)}>
          <SheetContent side="right" className="gap-0 p-0 data-[side=right]:w-[clamp(320px,30vw,680px)]">
            {selected && (
              <>
                <SheetHeader className="px-4">
                  <SheetTitle className="font-mono">{selected.key}</SheetTitle>
                  <SheetDescription>编辑描述、参数默认值与 Agent 绑定</SheetDescription>
                </SheetHeader>
                <ToolEditor
                  key={selected.key}
                  tool={selected}
                  agents={agents}
                  captureOn={captureOn}
                  onSaved={reload}
                  onClose={() => setSelectedKey(null)}
                />
              </>
            )}
          </SheetContent>
        </Sheet>

        <CustomToolDialog
          edit={customEdit}
          agents={agents}
          onClose={() => setCustomEdit(null)}
          onSaved={() => {
            setCustomEdit(null);
            reload();
          }}
        />
      </div>
    </PageShell>
  );
}

// ---- 自定义工具编辑器 ----

type ExecState = {
  command: string;
  code: string;
  method: string;
  url: string;
  headers: string;
  body: string;
  timeout_ms: string;
  proxy: string;
  use_recording_proxy: boolean;
};

function CustomToolDialog({
  edit,
  agents,
  onClose,
  onSaved,
}: {
  edit: Tool | "new" | null;
  agents: Agent[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const isNew = edit === "new";
  const tool = edit && edit !== "new" ? edit : null;
  const [key, setKey] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [kind, setKind] = React.useState<"shell" | "command" | "script" | "http">("shell");
  const [ex, setEx] = React.useState<ExecState>({
    command: "",
    code: "",
    method: "GET",
    url: "",
    headers: "",
    body: "",
    timeout_ms: "",
    proxy: "",
    use_recording_proxy: false,
  });
  const [schemaText, setSchemaText] = React.useState("");
  const [bound, setBound] = React.useState<string[]>([]);
  const [deferred, setDeferred] = React.useState(false);
  const [enabled, setEnabled] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [paramsText, setParamsText] = React.useState("");
  const [testing, setTesting] = React.useState(false);
  const [testResult, setTestResult] = React.useState<{ output: string; is_error: boolean } | null>(null);

  // (re)load form state when opening.
  React.useEffect(() => {
    if (!edit) return;
    setParamsText("");
    setTestResult(null);
    if (edit === "new") {
      setKey("");
      setDescription("");
      setKind("shell");
      setEx({
        command: "",
        code: "",
        method: "GET",
        url: "",
        headers: "",
        body: "",
        timeout_ms: "",
        proxy: "",
        use_recording_proxy: false,
      });
      setSchemaText("");
      setBound([]);
      setDeferred(false);
      setEnabled(true);
      return;
    }
    const t = edit;
    const e = (t.exec ?? {}) as Record<string, unknown>;
    setKey(t.key);
    setDescription(t.description);
    setKind((t.kind as "shell" | "command" | "script" | "http") ?? "shell");
    setEx({
      command: String(e.command ?? ""),
      code: String(e.code ?? ""),
      method: String(e.method ?? "GET"),
      url: String(e.url ?? ""),
      headers: e.headers ? JSON.stringify(e.headers, null, 2) : "",
      body: String(e.body ?? ""),
      timeout_ms: e.timeout_ms ? String(e.timeout_ms) : "",
      proxy: String(e.proxy ?? ""),
      use_recording_proxy: !!e.use_recording_proxy,
    });
    setSchemaText(t.schema && Object.keys(t.schema).length ? JSON.stringify(t.schema, null, 2) : "");
    setBound(t.agents ?? []);
    setDeferred(!!t.deferred);
    setEnabled(t.enabled);
  }, [edit]);

  const toggleAgent = (k: string) => setBound((b) => (b.includes(k) ? b.filter((x) => x !== k) : [...b, k]));

  function buildExec(): Record<string, unknown> {
    if (kind === "shell") return {};
    const t = ex.timeout_ms ? Number(ex.timeout_ms) : undefined;
    if (kind === "command") return { command: ex.command, timeout_ms: t };
    if (kind === "script") return { code: ex.code, timeout_ms: t };
    let headers: Record<string, string> = {};
    if (ex.headers.trim()) {
      try {
        headers = JSON.parse(ex.headers);
      } catch {
        /* validated on save */
      }
    }
    return {
      method: ex.method,
      url: ex.url,
      headers,
      body: ex.body,
      timeout_ms: t,
      proxy: ex.proxy,
      use_recording_proxy: ex.use_recording_proxy,
    };
  }

  async function save() {
    if (isNew && !/^[a-z][a-z0-9_]*$/.test(key.trim())) {
      toast.error("key 需小写字母开头，仅含小写字母/数字/下划线");
      return;
    }
    let schema: Record<string, unknown> = {};
    if (schemaText.trim()) {
      try {
        schema = JSON.parse(schemaText);
      } catch {
        toast.error("参数 JSON Schema 格式错误");
        return;
      }
    }
    if (kind === "http" && ex.headers.trim()) {
      try {
        JSON.parse(ex.headers);
      } catch {
        toast.error("headers JSON 格式错误");
        return;
      }
    }
    if (kind === "http") {
      const props = (schema as { properties?: Record<string, unknown> }).properties;
      if (!props || Object.keys(props).length === 0) {
        toast.error("http 工具必须提供参数 JSON Schema（含 properties，不能留空）");
        return;
      }
    }
    setSaving(true);
    const payload = {
      description,
      schema: kind === "shell" ? {} : schema,
      agents: bound,
      enabled,
      kind,
      exec: buildExec(),
      deferred: kind === "shell" ? false : deferred,
    };
    try {
      if (isNew) await api.createCustomTool({ key: key.trim(), ...payload });
      else await api.updateCustomTool(tool!.key, payload);
      toast.success(isNew ? "已创建自定义工具" : "已保存");
      onSaved();
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }
  async function del() {
    if (!tool) return;
    try {
      await api.deleteCustomTool(tool.key);
      toast.success("已删除");
      onSaved();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  }
  // runTest dry-runs the CURRENT form (unsaved) with the sample params, so a
  // template/script/request can be debugged before saving.
  async function runTest() {
    let params: Record<string, unknown> = {};
    if (paramsText.trim()) {
      try {
        params = JSON.parse(paramsText);
      } catch {
        toast.error("测试参数 JSON 格式错误");
        return;
      }
    }
    if (kind === "http" && ex.headers.trim()) {
      try {
        JSON.parse(ex.headers);
      } catch {
        toast.error("headers JSON 格式错误");
        return;
      }
    }
    setTesting(true);
    setTestResult(null);
    try {
      const r = await api.testCustomTool({ kind, exec: buildExec(), params });
      setTestResult(r);
    } catch (e) {
      setTestResult({ output: (e as Error).message, is_error: true });
    } finally {
      setTesting(false);
    }
  }

  return (
    <Sheet open={!!edit} onOpenChange={(o) => !o && onClose()}>
      <SheetContent side="right" className="flex flex-col gap-0 p-0 data-[side=right]:w-[clamp(320px,48vw,680px)]">
        <SheetHeader className="px-4">
          <SheetTitle>{isNew ? "新建自定义工具" : `编辑 ${tool?.key}`}</SheetTitle>
          <SheetDescription>
            shell=bash 环境声明(只需名称+描述，告知模型可用 bash 调用)；command/script/http 需写执行规格。
          </SheetDescription>
        </SheetHeader>

        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pb-4">
          <div className="grid gap-1.5">
            <Label className="text-xs">Key</Label>
            <Input
              className="font-mono"
              placeholder="如 nmap_scan"
              value={key}
              disabled={!isNew}
              onChange={(e) => setKey(e.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label className="text-xs">描述(发给模型)</Label>
            <Textarea rows={2} value={description} onChange={(e) => setDescription(e.target.value)} />
          </div>

          <div className="grid gap-1.5">
            <Label className="text-xs">类型</Label>
            <Select value={kind} onValueChange={(v) => setKind(v as "shell" | "command" | "script" | "http")}>
              <SelectTrigger className="w-56">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="shell">shell（bash 环境声明）</SelectItem>
                <SelectItem value="command">command（shell 命令模板）</SelectItem>
                <SelectItem value="script">script（Python 脚本）</SelectItem>
                <SelectItem value="http">http（API 请求）</SelectItem>
              </SelectContent>
            </Select>
            {kind === "shell" && (
              <p className="text-muted-foreground text-xs">
                适合 nmap、sqlmap、ffuf 等出名工具——模型已知用法，只需声明"可在 bash 中调用"即可。名称+描述会追加到 Bash
                工具描述里。
              </p>
            )}
          </div>

          {kind === "command" && (
            <div className="grid gap-1.5">
              <Label className="text-xs">
                命令模板（占位符 {"{param}"}，如 nmap -p {"{ports}"} {"{target}"}）
              </Label>
              <Textarea
                className="font-mono text-xs"
                rows={2}
                value={ex.command}
                onChange={(e) => setEx({ ...ex, command: e.target.value })}
              />
            </div>
          )}
          {kind === "script" && (
            <div className="grid gap-1.5">
              <Label className="text-xs">Python 正文（参数走 stdin JSON / os.environ["TOOL_X"]）</Label>
              <Textarea
                className="font-mono text-xs"
                rows={10}
                value={ex.code}
                placeholder={"import json,sys\nargs=json.load(sys.stdin)\nprint(...)"}
                onChange={(e) => setEx({ ...ex, code: e.target.value })}
              />
            </div>
          )}
          {kind === "http" && (
            <div className="grid gap-2">
              <div className="flex gap-2">
                <div className="grid gap-1.5">
                  <Label className="text-xs">Method</Label>
                  <Input
                    className="w-24"
                    value={ex.method}
                    onChange={(e) => setEx({ ...ex, method: e.target.value })}
                  />
                </div>
                <div className="grid flex-1 gap-1.5">
                  <Label className="text-xs">URL（可含 {"{param}"}）</Label>
                  <Input
                    className="font-mono text-xs"
                    value={ex.url}
                    onChange={(e) => setEx({ ...ex, url: e.target.value })}
                  />
                </div>
              </div>
              <div className="grid gap-1.5">
                <Label className="text-xs">Headers（JSON，可含 {"{param}"}）</Label>
                <Textarea
                  className="font-mono text-xs"
                  rows={2}
                  value={ex.headers}
                  placeholder={'{"Authorization": "Bearer {token}"}'}
                  onChange={(e) => setEx({ ...ex, headers: e.target.value })}
                />
              </div>
              <div className="grid gap-1.5">
                <Label className="text-xs">Body（可含 {"{param}"}）</Label>
                <Textarea
                  className="font-mono text-xs"
                  rows={2}
                  value={ex.body}
                  onChange={(e) => setEx({ ...ex, body: e.target.value })}
                />
              </div>
              <div className="flex items-center gap-4">
                <div className="grid gap-1.5">
                  <Label className="text-xs">代理 URL（空=直连）</Label>
                  <Input
                    className="font-mono text-xs w-56"
                    value={ex.proxy}
                    onChange={(e) => setEx({ ...ex, proxy: e.target.value })}
                  />
                </div>
                <label htmlFor="ct-rec-proxy" className="mt-4 flex items-center gap-2 text-sm">
                  <Checkbox
                    id="ct-rec-proxy"
                    checked={ex.use_recording_proxy}
                    onCheckedChange={(v) => setEx({ ...ex, use_recording_proxy: !!v })}
                  />
                  走记录代理
                </label>
              </div>
            </div>
          )}

          {kind !== "shell" && (
            <div className="flex items-center gap-3">
              <div className="grid gap-1.5">
                <Label className="text-xs">超时(ms，空=默认)</Label>
                <Input
                  type="number"
                  className="w-32"
                  value={ex.timeout_ms}
                  onChange={(e) => setEx({ ...ex, timeout_ms: e.target.value })}
                />
              </div>
            </div>
          )}

          {kind !== "shell" && (
            <div className="grid gap-1.5">
              <Label className="text-xs">
                参数 JSON Schema
                {kind === "http" ? "（http 工具必填，需含 properties）" : "（留空 = 自动给 {args} 薄壳）"}
              </Label>
              <Textarea
                className="font-mono text-xs"
                rows={4}
                value={schemaText}
                placeholder={'{"type":"object","properties":{"target":{"type":"string"}},"required":["target"]}'}
                onChange={(e) => setSchemaText(e.target.value)}
              />
            </div>
          )}

          <div className="grid gap-1.5">
            <Label className="text-muted-foreground text-xs">绑定 Agent</Label>
            <div className="flex flex-wrap gap-3">
              {agents.map((a) => (
                <label key={a.key} htmlFor={`ct-agent-${a.key}`} className="flex items-center gap-2 text-sm">
                  <Checkbox
                    id={`ct-agent-${a.key}`}
                    checked={bound.includes(a.key)}
                    onCheckedChange={() => toggleAgent(a.key)}
                  />
                  {a.name}
                  <span className="text-muted-foreground font-mono text-xs">{a.key}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-6">
            <label htmlFor="ct-enabled" className="flex items-center gap-2 text-sm">
              <Switch id="ct-enabled" checked={enabled} onCheckedChange={setEnabled} /> 启用
            </label>
            {kind !== "shell" && (
              <label htmlFor="ct-deferred" className="flex items-center gap-2 text-sm">
                <Switch id="ct-deferred" checked={deferred} onCheckedChange={setDeferred} />{" "}
                deferred（大量不常用工具才开）
              </label>
            )}
          </div>

          {kind !== "shell" && (
            <div className="grid gap-1.5 rounded-md border p-3">
              <Label className="text-xs font-medium">测试运行（用当前表单，不会保存）</Label>
              <Textarea
                className="font-mono text-xs"
                rows={2}
                value={paramsText}
                placeholder={'示例参数 JSON，如 {"target":"example.com"}'}
                onChange={(e) => setParamsText(e.target.value)}
              />
              <div>
                <Button size="sm" variant="outline" onClick={runTest} disabled={testing}>
                  <PlayIcon /> {testing ? "运行中…" : "测试运行"}
                </Button>
              </div>
              {testResult && (
                <pre
                  className={
                    "max-h-64 overflow-auto whitespace-pre-wrap break-words rounded bg-muted p-2 font-mono text-xs " +
                    (testResult.is_error ? "text-destructive" : "")
                  }
                >
                  {testResult.output || "（无输出）"}
                </pre>
              )}
            </div>
          )}
        </div>

        <Separator />
        <div className="flex items-center gap-2 p-4">
          <Button size="sm" onClick={save} disabled={saving}>
            <SaveIcon /> {isNew ? "创建" : "保存"}
          </Button>
          {!isNew && (
            <Button size="sm" variant="outline" className="text-destructive" onClick={del}>
              <Trash2Icon /> 删除
            </Button>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
