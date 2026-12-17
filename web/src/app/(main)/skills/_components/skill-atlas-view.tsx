"use client";

import * as React from "react";

import {
  CompassIcon,
  FolderOpenIcon,
  InfoIcon,
  Loader2Icon,
  PencilIcon,
  PlusIcon,
  SearchIcon,
  Trash2Icon,
  WorkflowIcon,
  WrenchIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { SkillItem } from "@/lib/types";
import { cn } from "@/lib/utils";

// 三层：招式（怎么打）/ 工具（怎么接）/ 流程（何时做什么）。
// 只做展示分组，不改 Agent 侧的清单顺序。
type LayerKey = "technique" | "tooling" | "doctrine";
const LAYERS: { key: LayerKey; label: string; desc: string; icon: React.ElementType; tone: string }[] = [
  {
    key: "technique",
    label: "招式",
    desc: "怎么打 — 具体漏洞与利用手法",
    icon: CompassIcon,
    tone: "text-tone-blue bg-blue-50",
  },
  {
    key: "tooling",
    label: "工具",
    desc: "怎么接 — MCP 与工具适配",
    icon: WrenchIcon,
    tone: "text-tone-amber bg-amber-50",
  },
  {
    key: "doctrine",
    label: "流程",
    desc: "何时做什么 — 方法与纪律",
    icon: WorkflowIcon,
    tone: "text-tone-green bg-emerald-50",
  },
];

// category 的人类可读名；未列出的原样显示。
const CAT_LABEL: Record<string, string> = {
  web: "Web 应用",
  pwn: "二进制与内存",
  crypto: "密码学",
  system: "系统与内网",
  mobile: "移动端",
  cloud: "云与供应链",
  ai: "AI / LLM",
  tradecraft: "隐蔽与取证",
  tooling: "工具适配",
  doctrine: "方法与纪律",
};

type SkillForm = { name: string; description: string; content: string };

export function SkillAtlasView() {
  const [skills, setSkills] = React.useState<SkillItem[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [query, setQuery] = React.useState("");
  const [layer, setLayer] = React.useState<LayerKey | "all">("all");
  const [selected, setSelected] = React.useState<SkillItem | null>(null);
  const [content, setContent] = React.useState("");
  const [reading, setReading] = React.useState(false);
  const [editorOpen, setEditorOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<SkillItem | null>(null);
  const [form, setForm] = React.useState<SkillForm>({ name: "", description: "", content: "" });
  const [saving, setSaving] = React.useState(false);
  const [deleting, setDeleting] = React.useState<SkillItem | null>(null);
  const [removing, setRemoving] = React.useState(false);

  const loadSkills = React.useCallback(() => {
    setLoading(true);
    return api
      .skills()
      .then(setSkills)
      .catch((e) => toast.error(`加载技能图谱失败：${(e as Error).message}`))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    void loadSkills();
  }, [loadSkills]);

  const openSkill = React.useCallback((s: SkillItem) => {
    setSelected(s);
    setContent("");
    setReading(true);
    api
      .readSkillFile(s.name, "SKILL.md")
      .then(setContent)
      .catch((e) => toast.error(`读取技能正文失败：${(e as Error).message}`))
      .finally(() => setReading(false));
  }, []);

  const openCreate = React.useCallback(() => {
    setEditing(null);
    setForm({ name: "", description: "", content: "" });
    setEditorOpen(true);
  }, []);

  const openEditor = React.useCallback(async (s: SkillItem) => {
    setSelected(null);
    setReading(true);
    try {
      const raw = await api.readSkillFile(s.name, "SKILL.md");
      setEditing(s);
      setForm({ name: s.name, description: s.description ?? "", content: raw });
      setEditorOpen(true);
    } catch (e) {
      toast.error(`读取技能正文失败：${(e as Error).message}`);
    } finally {
      setReading(false);
    }
  }, []);

  const saveSkill = React.useCallback(async () => {
    const name = form.name.trim();
    if (!name) {
      toast.error("请填写技能名称");
      return;
    }
    if (!editing && !form.description.trim()) {
      toast.error("请填写 description");
      return;
    }
    if (editing && !form.content.trim()) {
      toast.error("SKILL.md 内容不能为空");
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await api.writeSkillFile(editing.name, "SKILL.md", form.content);
        toast.success("技能正文已保存");
      } else {
        await api.createSkill({
          name,
          description: form.description.trim(),
          instructions: form.content.trim() || undefined,
        });
        toast.success("技能已创建");
      }
      setEditorOpen(false);
      await loadSkills();
    } catch (e) {
      toast.error(`${editing ? "保存" : "创建"}失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }, [editing, form, loadSkills]);

  const runDelete = React.useCallback(async () => {
    if (!deleting) return;
    setRemoving(true);
    try {
      await api.deleteSkill(deleting.name);
      toast.success("技能已删除");
      setDeleting(null);
      setSelected(null);
      await loadSkills();
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    } finally {
      setRemoving(false);
    }
  }, [deleting, loadSkills]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return skills.filter((s) => {
      if (layer !== "all" && s.layer !== layer) return false;
      if (!q) return true;
      return [s.name, s.description, s.category, ...(s.tags ?? [])]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
  }, [skills, layer, query]);

  const grouped = React.useMemo(() => {
    const byLayer = new Map<LayerKey, Map<string, SkillItem[]>>();
    for (const s of filtered) {
      const lk = (s.layer ?? "technique") as LayerKey;
      const cat = s.category ?? "other";
      if (!byLayer.has(lk)) byLayer.set(lk, new Map());
      const cats = byLayer.get(lk)!;
      if (!cats.has(cat)) cats.set(cat, []);
      cats.get(cat)!.push(s);
    }
    return byLayer;
  }, [filtered]);

  const counts = React.useMemo(() => {
    const m: Record<string, number> = {};
    for (const s of skills) m[s.layer ?? "technique"] = (m[s.layer ?? "technique"] ?? 0) + 1;
    return m;
  }, [skills]);

  const categoryCount = React.useMemo(() => new Set(skills.map((s) => s.category ?? "other")).size, [skills]);
  const usedCount = React.useMemo(() => skills.filter((s) => s.calls > 0).length, [skills]);

  return (
    <div className="flex h-full flex-col gap-4 px-4 pb-4 md:px-6 md:pb-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="pt-2 text-xs text-muted-foreground">
          {skills.length} 个技能按三层归类 — 招式、工具、流程。分类只给人和按需检索用，不占 Agent 的发现预算。
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-full sm:w-64">
            <SearchIcon className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="搜索技能名、标签、定位…"
              className="pl-8"
            />
            {query && (
              <button
                type="button"
                className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                onClick={() => setQuery("")}
                aria-label="清除搜索"
              >
                <XIcon className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
          <Button size="sm" onClick={openCreate}>
            <PlusIcon className="h-4 w-4" />
            新增技能
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => setLayer("all")}
          className={cn(
            "flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm transition-colors",
            layer === "all"
              ? "border-primary bg-primary/10 text-primary"
              : "border-border bg-background text-muted-foreground hover:bg-muted",
          )}
        >
          全部 <span className="text-xs opacity-60">{skills.length}</span>
        </button>
        {LAYERS.map((l) => (
          <button
            type="button"
            key={l.key}
            onClick={() => setLayer(l.key)}
            className={cn(
              "flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm transition-colors",
              layer === l.key
                ? "border-primary bg-primary/10 text-primary"
                : "border-border bg-background text-muted-foreground hover:bg-muted",
            )}
          >
            <l.icon className="h-3.5 w-3.5" />
            {l.label} <span className="text-xs opacity-60">{counts[l.key] ?? 0}</span>
          </button>
        ))}
      </div>

      {/* 技能数量 / 分类汇总：把散落在筛选按钮上的计数收拢成一条可读的统计条 */}
      <div className="space-y-2">
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
          <div className="rounded-lg border p-3">
            <p className="text-2xl font-semibold tabular-nums">{skills.length}</p>
            <p className="text-xs font-medium">技能总数</p>
          </div>
          {LAYERS.map((l) => (
            <div key={l.key} className="rounded-lg border p-3">
              <p className="text-2xl font-semibold tabular-nums">{counts[l.key] ?? 0}</p>
              <p className="text-xs font-medium">{l.label}</p>
            </div>
          ))}
          <div className="rounded-lg border p-3">
            <p className="text-2xl font-semibold tabular-nums">{categoryCount}</p>
            <p className="text-xs font-medium">分类</p>
          </div>
          <div className="rounded-lg border p-3">
            <p className="text-2xl font-semibold tabular-nums">{usedCount}</p>
            <p className="text-xs font-medium">已调用</p>
          </div>
        </div>

        {/* 依赖图谱的前置条件：数据模型里没有技能间依赖字段，前端不生成假边 */}
        <div className="flex items-start gap-2 rounded-lg border border-dashed bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
          <InfoIcon className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>
            依赖图谱需要后端在 skill 数据中提供技能间依赖字段（如 depends_on / requires）；当前 api.skills()
            仅返回分类、标签与调用统计，前端无法独立生成真实的技能依赖边。
          </span>
        </div>
      </div>

      <ScrollArea className="min-h-0 flex-1">
        {loading ? (
          <div className="flex h-40 items-center justify-center text-muted-foreground">
            <Loader2Icon className="mr-2 h-5 w-5 animate-spin" />
            加载中…
          </div>
        ) : filtered.length === 0 ? (
          <div className="flex h-40 flex-col items-center justify-center gap-2 text-sm text-muted-foreground">
            <FolderOpenIcon className="h-8 w-8 opacity-40" />
            {query ? "没有匹配的技能" : "这一层还是空的"}
          </div>
        ) : (
          <div className="space-y-7 pb-4">
            {LAYERS.filter((l) => (layer === "all" || layer === l.key) && grouped.has(l.key)).map((l) => (
              <section key={l.key}>
                <div className="mb-3 flex items-center gap-2 border-b pb-2">
                  <span className={cn("flex h-7 w-7 items-center justify-center rounded-md", l.tone)}>
                    <l.icon className="h-4 w-4" />
                  </span>
                  <div>
                    <h2 className="text-sm font-medium">{l.label}</h2>
                    <p className="text-xs text-muted-foreground">{l.desc}</p>
                  </div>
                  <Badge variant="outline" className="ml-auto text-xs">
                    {grouped.get(l.key)!.size} 类
                  </Badge>
                </div>
                <div className="space-y-5">
                  {[...grouped.get(l.key)!.entries()]
                    .sort((a, b) => a[0].localeCompare(b[0]))
                    .map(([cat, items]) => (
                      <div key={cat}>
                        <div className="mb-2 flex items-center gap-2">
                          <span className="text-xs font-medium text-muted-foreground">{CAT_LABEL[cat] ?? cat}</span>
                          <span className="text-[12px] text-muted-foreground/60">{items.length}</span>
                        </div>
                        <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
                          {items
                            .sort((a, b) => a.name.localeCompare(b.name))
                            .map((s) => (
                              <AtlasCard
                                key={s.name}
                                skill={s}
                                onOpen={() => openSkill(s)}
                                onEdit={() => void openEditor(s)}
                                onDelete={() => setDeleting(s)}
                              />
                            ))}
                        </div>
                      </div>
                    ))}
                </div>
              </section>
            ))}
          </div>
        )}
      </ScrollArea>

      <Sheet open={!!selected} onOpenChange={(o) => !o && setSelected(null)}>
        <SheetContent className="w-full data-[side=right]:sm:max-w-4xl">
          <SheetHeader className="mx-auto w-full max-w-3xl border-b pb-3 text-left">
            <SheetTitle className="pr-6 font-mono text-sm">{selected?.name ?? "技能"}</SheetTitle>
            {selected?.category && (
              <div className="flex flex-wrap items-center gap-1.5 pt-1">
                <Badge variant="outline" className="text-xs">
                  {CAT_LABEL[selected.category] ?? selected.category}
                </Badge>
                {(selected.tags ?? [])
                  .filter((t) => t !== selected.category && t !== selected.layer)
                  .map((t) => (
                    <Badge key={t} variant="outline" className="text-xs">
                      {t}
                    </Badge>
                  ))}
                {selected.calls > 0 && <span className="text-xs text-muted-foreground">加载 {selected.calls} 次</span>}
              </div>
            )}
          </SheetHeader>
          <div className="flex items-center justify-end gap-2 border-b px-4 py-2">
            <Button
              size="sm"
              variant="outline"
              disabled={!selected}
              onClick={() => selected && void openEditor(selected)}
            >
              <PencilIcon className="h-3.5 w-3.5" />
              编辑
            </Button>
            <Button size="sm" variant="outline" disabled={!selected} onClick={() => selected && setDeleting(selected)}>
              <Trash2Icon className="h-3.5 w-3.5" />
              删除
            </Button>
          </div>
          <ScrollArea className="min-h-[320px] max-h-[70vh] pr-4">
            {reading ? (
              <div className="flex h-40 items-center justify-center text-muted-foreground">
                <Loader2Icon className="mr-2 h-5 w-5 animate-spin" />
                读取中…
              </div>
            ) : content ? (
              <div className="mx-auto max-w-3xl py-5">
                <Markdown text={content} />
              </div>
            ) : null}
          </ScrollArea>
        </SheetContent>
      </Sheet>

      {/* 删除二次确认 */}
      <AlertDialog open={!!deleting} onOpenChange={(o) => !o && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除技能</AlertDialogTitle>
            <AlertDialogDescription>
              将删除技能「{deleting?.name}」及其整个目录，此操作不可撤销。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={removing}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={removing}
              onClick={(e) => {
                e.preventDefault();
                void runDelete();
              }}
            >
              {removing ? "删除中…" : "删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* 新增 / 编辑技能 */}
      <Sheet open={editorOpen} onOpenChange={setEditorOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 data-[side=right]:sm:max-w-xl">
          <SheetHeader className="px-4 pt-4 text-left">
            <SheetTitle>{editing ? "编辑技能" : "新增技能"}</SheetTitle>
            <p className="text-xs text-muted-foreground">
              {editing ? "直接修改 SKILL.md 全文并保存。" : "创建技能目录并生成 SKILL.md。"}
            </p>
          </SheetHeader>
          <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 py-4">
            <div className="grid gap-1.5">
              <Label htmlFor="atlas-name">
                技能名称 <span className="text-destructive">*</span>
              </Label>
              <Input
                id="atlas-name"
                placeholder="new-skill"
                value={form.name}
                disabled={!!editing}
                onChange={(e) => setForm((cur) => ({ ...cur, name: e.target.value }))}
              />
              <p className="text-xs text-muted-foreground">小写字母 / 数字 / 连字符</p>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="atlas-desc">
                description <span className="text-destructive">*</span>
              </Label>
              <Textarea
                id="atlas-desc"
                rows={3}
                className="resize-none"
                placeholder="这个技能做什么、何时使用"
                value={form.description}
                disabled={!!editing}
                onChange={(e) => setForm((cur) => ({ ...cur, description: e.target.value }))}
              />
              {editing && <p className="text-xs text-muted-foreground">description 在 SKILL.md 头部修改。</p>}
            </div>
            <div className="flex min-h-72 flex-1 flex-col gap-1.5">
              <Label htmlFor="atlas-content">{editing ? "SKILL.md 全文" : "正文（可选）"}</Label>
              <Textarea
                id="atlas-content"
                className="min-h-72 flex-1 resize-none font-mono text-sm leading-relaxed"
                placeholder={"## 执行方法\n\n1. 先探测\n2. 再验证"}
                value={form.content}
                onChange={(e) => setForm((cur) => ({ ...cur, content: e.target.value }))}
              />
            </div>
          </div>
          <SheetFooter className="flex-row justify-end gap-2 border-t px-4 py-3">
            <Button variant="outline" onClick={() => setEditorOpen(false)}>
              取消
            </Button>
            <Button onClick={() => void saveSkill()} disabled={saving}>
              {saving ? "保存中…" : editing ? "保存" : "创建"}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </div>
  );
}

function AtlasCard({
  skill,
  onOpen,
  onEdit,
  onDelete,
}: {
  skill: SkillItem;
  onOpen: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  return (
    <div className="group relative rounded-lg border bg-card transition-all hover:border-primary/40 hover:shadow-sm">
      <button type="button" onClick={onOpen} className="flex w-full flex-col p-3 text-left">
        <div className="flex items-center justify-between gap-2 pr-12">
          <span className="truncate font-mono text-xs font-medium group-hover:text-primary">{skill.name}</span>
          {skill.calls > 0 && <span className="shrink-0 text-[12px] text-muted-foreground">{skill.calls} 次</span>}
        </div>
        <p className="mt-1.5 line-clamp-2 text-xs leading-relaxed text-muted-foreground">
          {skill.description ?? "（暂无 description）"}
        </p>
        {!!skill.tags?.length && (
          <div className="mt-2 flex flex-wrap gap-1">
            {skill.tags.slice(0, 3).map((t) => (
              <span key={t} className="rounded bg-muted px-1.5 py-0.5 text-[12px] text-muted-foreground">
                {t}
              </span>
            ))}
          </div>
        )}
      </button>
      <div className="absolute right-2 top-2 flex items-center gap-0.5">
        <button
          type="button"
          aria-label={`编辑 ${skill.name}`}
          title="编辑技能"
          className="rounded p-1 text-muted-foreground opacity-60 transition-opacity hover:bg-muted hover:text-foreground focus-visible:opacity-100 group-hover:opacity-100"
          onClick={onEdit}
        >
          <PencilIcon className="h-3.5 w-3.5" />
        </button>
        <button
          type="button"
          aria-label={`删除 ${skill.name}`}
          title="删除技能"
          className="rounded p-1 text-muted-foreground opacity-60 transition-opacity hover:bg-destructive/10 hover:text-destructive focus-visible:opacity-100 group-hover:opacity-100"
          onClick={onDelete}
        >
          <Trash2Icon className="h-3.5 w-3.5" />
        </button>
      </div>
    </div>
  );
}
