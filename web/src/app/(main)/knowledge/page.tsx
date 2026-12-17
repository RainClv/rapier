"use client";

import * as React from "react";

import {
  BookOpenIcon,
  CompassIcon,
  FolderOpenIcon,
  Loader2Icon,
  MapIcon,
  PencilIcon,
  PlusIcon,
  SearchIcon,
  SparklesIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { KnowledgeDetail, KnowledgeItem, KnowledgeKind, KnowledgeWrite } from "@/lib/types";
import { cn } from "@/lib/utils";

// 四类条目的展示配置：图标、标题、说明、配色（Tailwind 静态类，避免动态拼类名）。
const CATEGORY: Record<
  KnowledgeKind,
  { label: string; desc: string; icon: React.ElementType; badge: string; dot: string }
> = {
  index: {
    label: "总览",
    desc: "从哪起步",
    icon: BookOpenIcon,
    badge: "bg-slate-100 text-tone-slate",
    dot: "bg-slate-500",
  },
  capability: {
    label: "能力地图",
    desc: "我该具备什么",
    icon: MapIcon,
    badge: "bg-blue-100 text-tone-blue",
    dot: "bg-blue-500",
  },
  mindset: {
    label: "思路方法",
    desc: "面对目标怎么想",
    icon: SparklesIcon,
    badge: "bg-violet-100 text-tone-violet",
    dot: "bg-violet-500",
  },
  direction: {
    label: "方向罗盘",
    desc: "往哪打、值不值",
    icon: CompassIcon,
    badge: "bg-emerald-100 text-tone-green",
    dot: "bg-emerald-500",
  },
};

const ORDER: KnowledgeKind[] = ["index", "capability", "mindset", "direction"];

// 新增条目的默认落盘目录，与 knowledge/ 下现有结构一致。
const KIND_DIR: Record<KnowledgeKind, string> = {
  index: "index",
  capability: "capabilities",
  mindset: "mindsets",
  direction: "directions",
};

function defaultPath(kind: KnowledgeKind, name: string): string {
  const slug = name.trim().replace(/\s+/g, "-");
  return slug ? `${KIND_DIR[kind]}/${slug}.md` : `${KIND_DIR[kind]}/`;
}

type KnowledgeForm = {
  path: string;
  name: string;
  kind: KnowledgeKind;
  title: string;
  humanSummary: string;
  description: string;
  tags: string;
  relatedSkills: string;
  body: string;
};

function emptyForm(kind: KnowledgeKind = "mindset"): KnowledgeForm {
  return {
    path: defaultPath(kind, ""),
    name: "",
    kind,
    title: "",
    humanSummary: "",
    description: "",
    tags: "",
    relatedSkills: "",
    body: "",
  };
}

// 标题在表单里单独编辑，正文保存时再拼回 H1。
function splitH1(content: string, fallback: string): { title: string; body: string } {
  const text = content.replace(/^\s+/, "");
  const nl = text.indexOf("\n");
  const first = nl < 0 ? text : text.slice(0, nl);
  if (first.startsWith("# ")) {
    return { title: first.slice(2).trim(), body: (nl < 0 ? "" : text.slice(nl + 1)).replace(/^\s+/, "") };
  }
  return { title: fallback, body: text.trim() };
}

function splitList(value: string): string[] {
  return value
    .split(/[,，]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export default function KnowledgePage() {
  const [items, setItems] = React.useState<KnowledgeItem[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [kind, setKind] = React.useState<KnowledgeKind | "all">("all");
  const [query, setQuery] = React.useState("");
  const [selected, setSelected] = React.useState<KnowledgeItem | null>(null);
  const [detail, setDetail] = React.useState<KnowledgeDetail | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [editorOpen, setEditorOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<KnowledgeItem | null>(null);
  const [form, setForm] = React.useState<KnowledgeForm>(emptyForm());
  const [pathTouched, setPathTouched] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [deleting, setDeleting] = React.useState<KnowledgeItem | null>(null);
  const [removing, setRemoving] = React.useState(false);

  const loadItems = React.useCallback(() => {
    setLoading(true);
    return api
      .knowledge()
      .then(setItems)
      .catch((e) => toast.error(`加载知识库失败：${(e as Error).message}`))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    void loadItems();
  }, [loadItems]);

  const setField = <K extends keyof KnowledgeForm>(key: K, value: KnowledgeForm[K]) =>
    setForm((cur) => ({ ...cur, [key]: value }));

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((it) => {
      if (kind !== "all" && it.kind !== kind) return false;
      if (!q) return true;
      return [it.title, it.name, it.humanSummary, it.description, ...(it.tags ?? [])]
        .filter(Boolean)
        .some((s) => String(s).toLowerCase().includes(q));
    });
  }, [items, kind, query]);

  const counts = React.useMemo(() => {
    const m: Partial<Record<KnowledgeKind | "all", number>> = { all: items.length };
    for (const it of items) m[it.kind] = (m[it.kind] ?? 0) + 1;
    return m;
  }, [items]);

  const openItem = React.useCallback((it: KnowledgeItem) => {
    setSelected(it);
    setDetail(null);
    setDetailLoading(true);
    api
      .readKnowledge(it.path)
      .then(setDetail)
      .catch((e) => toast.error(`读取条目失败：${(e as Error).message}`))
      .finally(() => setDetailLoading(false));
  }, []);

  const openCreate = React.useCallback(() => {
    setEditing(null);
    setPathTouched(false);
    setForm(emptyForm(kind === "all" ? "mindset" : kind));
    setEditorOpen(true);
  }, [kind]);

  const openEditor = React.useCallback((item: KnowledgeItem, d: KnowledgeDetail) => {
    const { title, body } = splitH1(d.content, item.title || item.name);
    setEditing(item);
    setPathTouched(true);
    setForm({
      path: item.path,
      name: d.name || item.name,
      kind: d.kind,
      title,
      humanSummary: d.humanSummary || item.humanSummary || "",
      description: d.description || item.description || "",
      tags: item.tags.join(", "),
      relatedSkills: item.relatedSkills.join(", "),
      body,
    });
    setSelected(null);
    setEditorOpen(true);
  }, []);

  const saveKnowledge = React.useCallback(async () => {
    const title = form.title.trim();
    const path = form.path.trim();
    const name = form.name.trim();
    if (!path || !name || !title) {
      toast.error("请填写文件路径、标识名和标题");
      return;
    }
    if (!path.toLowerCase().endsWith(".md")) {
      toast.error("文件路径需以 .md 结尾");
      return;
    }
    const body = form.body.trim();
    if (!body) {
      toast.error("请填写正文");
      return;
    }
    const payload: KnowledgeWrite = {
      path,
      name,
      description: form.description.trim(),
      humanSummary: form.humanSummary.trim(),
      kind: form.kind,
      tags: splitList(form.tags),
      relatedSkills: splitList(form.relatedSkills),
      content: `# ${title}\n\n${body}`,
    };
    setSaving(true);
    try {
      if (editing) {
        await api.updateKnowledge(editing.path, payload);
        toast.success("条目已更新");
      } else {
        await api.createKnowledge(payload);
        toast.success("条目已创建");
      }
      setEditorOpen(false);
      await loadItems();
    } catch (e) {
      toast.error((editing ? "更新失败：" : "创建失败：") + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }, [editing, form, loadItems]);

  const runDelete = React.useCallback(async () => {
    if (!deleting) return;
    setRemoving(true);
    try {
      await api.deleteKnowledge(deleting.path);
      toast.success("条目已删除");
      setDeleting(null);
      setSelected(null);
      await loadItems();
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    } finally {
      setRemoving(false);
    }
  }, [deleting, loadItems]);

  return (
    <PageShell mode="fullHeight">
      <div className="flex h-full min-h-0 flex-col gap-4 overflow-y-auto p-4 md:p-6">
        {/* 页头 */}
        <PageHeader
          title="知识库"
          description="能力 · 思路 · 方向 —— 不教招式，只记心法。人与 Agent 共读同一份。"
          scope="GLOBAL"
          icon={<BookOpenIcon />}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-full sm:w-64">
                <SearchIcon className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="搜索标题、标签、思路…"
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
                新增
              </Button>
            </div>
          }
        />

        {/* 分类导航 */}
        <div className="flex flex-wrap gap-2">
          <CategoryChip
            active={kind === "all"}
            count={counts.all ?? 0}
            label="全部"
            icon={FolderOpenIcon}
            onClick={() => setKind("all")}
          />
          {ORDER.map((k) => (
            <CategoryChip
              key={k}
              active={kind === k}
              count={counts[k] ?? 0}
              label={CATEGORY[k].label}
              icon={CATEGORY[k].icon}
              onClick={() => setKind(k)}
            />
          ))}
        </div>

        {/* 卡片列表 */}
        <ScrollArea className="min-h-0 flex-1">
          {loading ? (
            <div className="flex h-40 items-center justify-center text-muted-foreground">
              <Loader2Icon className="mr-2 h-5 w-5 animate-spin" />
              加载中…
            </div>
          ) : filtered.length === 0 ? (
            <div className="flex h-40 flex-col items-center justify-center gap-2 text-sm text-muted-foreground">
              <FolderOpenIcon className="h-8 w-8 opacity-40" />
              {query ? "没有匹配的条目" : "这个分类还是空的"}
            </div>
          ) : (
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
              {filtered.map((it) => (
                <KnowledgeCard
                  key={it.path}
                  item={it}
                  onOpen={() => openItem(it)}
                  onEdit={() => {
                    setSelected(it);
                    setDetail(null);
                    setDetailLoading(true);
                    api
                      .readKnowledge(it.path)
                      .then((d) => openEditor(it, d))
                      .catch((e) => toast.error(`读取条目失败：${(e as Error).message}`))
                      .finally(() => setDetailLoading(false));
                  }}
                  onDelete={() => setDeleting(it)}
                />
              ))}
            </div>
          )}
        </ScrollArea>

        {/* 阅读抽屉 */}
        <Sheet open={!!selected} onOpenChange={(o) => !o && setSelected(null)}>
          <SheetContent className="w-full data-[side=right]:sm:max-w-4xl">
            <SheetHeader className="mx-auto w-full max-w-3xl border-b pb-3 text-left">
              <SheetTitle className="flex items-center gap-2 pr-6">
                {selected && <span className={cn("h-2 w-2 shrink-0 rounded-full", CATEGORY[selected.kind].dot)} />}
                {detail?.title ?? selected?.title ?? "条目"}
              </SheetTitle>
              {selected && (
                <div className="flex flex-wrap items-center gap-1.5 pt-1">
                  <Badge className={cn("border-0", CATEGORY[selected.kind].badge)}>
                    {CATEGORY[selected.kind].label}
                  </Badge>
                  {(selected.tags ?? []).map((t: string) => (
                    <Badge key={t} variant="outline" className="text-xs">
                      {t}
                    </Badge>
                  ))}
                </div>
              )}
            </SheetHeader>
            <div className="flex items-center justify-end gap-2 border-b px-4 py-2">
              <Button
                size="sm"
                variant="outline"
                disabled={!detail || detailLoading}
                onClick={() => selected && detail && openEditor(selected, detail)}
              >
                <PencilIcon className="h-3.5 w-3.5" />
                编辑
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={!selected}
                onClick={() => selected && setDeleting(selected)}
              >
                <Trash2Icon className="h-3.5 w-3.5" />
                删除
              </Button>
            </div>
            <ScrollArea className="min-h-[320px] max-h-[70vh] pr-4">
              {detailLoading ? (
                <div className="flex h-40 items-center justify-center text-muted-foreground">
                  <Loader2Icon className="mr-2 h-5 w-5 animate-spin" />
                  读取中…
                </div>
              ) : detail ? (
                <div className="mx-auto max-w-3xl py-5">
                  <Markdown text={detail.content} />
                  {detail.description && (
                    <div className="mt-8 rounded-md border bg-muted/40 p-3 text-xs text-muted-foreground">
                      <div className="mb-1 font-medium text-foreground/80">给 Agent 的检索线索</div>
                      {detail.description}
                    </div>
                  )}
                  <div className="mt-2 break-all text-[12px] text-muted-foreground/70">
                    来源：knowledge/{detail.path}
                  </div>
                </div>
              ) : null}
            </ScrollArea>
          </SheetContent>
        </Sheet>

        {/* 删除二次确认 */}
        <AlertDialog open={!!deleting} onOpenChange={(o) => !o && setDeleting(null)}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>删除知识条目</AlertDialogTitle>
              <AlertDialogDescription>
                将删除 knowledge/{deleting?.path} 对应的 Markdown 文件，此操作不可撤销。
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

        {/* 新增 / 编辑抽屉 */}
        <Sheet open={editorOpen} onOpenChange={setEditorOpen}>
          <SheetContent side="right" className="flex w-full flex-col gap-0 data-[side=right]:sm:max-w-xl">
            <SheetHeader className="px-4 pt-4 text-left">
              <SheetTitle>{editing ? "编辑条目" : "新增条目"}</SheetTitle>
              <p className="text-xs text-muted-foreground">
                内容写入 knowledge/ 下的 Markdown 文件，人与 Agent 共读同一份。
              </p>
            </SheetHeader>
            <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 py-4">
              <div className="grid gap-1.5">
                <Label htmlFor="kb-title">
                  标题 <span className="text-destructive">*</span>
                </Label>
                <Input
                  id="kb-title"
                  placeholder="覆盖 > 巧妙"
                  value={form.title}
                  onChange={(e) => setField("title", e.target.value)}
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="grid gap-1.5">
                  <Label htmlFor="kb-path">
                    文件路径 <span className="text-destructive">*</span>
                  </Label>
                  <Input
                    id="kb-path"
                    placeholder="mindsets/new-idea.md"
                    value={form.path}
                    disabled={!!editing}
                    onChange={(e) => {
                      setField("path", e.target.value);
                      setPathTouched(true);
                    }}
                  />
                  <p className="text-xs text-muted-foreground">按分类自动生成，可手动修改；以 .md 结尾</p>
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="kb-name">
                    标识名 <span className="text-destructive">*</span>
                  </Label>
                  <Input
                    id="kb-name"
                    placeholder="new-idea"
                    value={form.name}
                    onChange={(e) => {
                      const value = e.target.value;
                      setForm((cur) => ({
                        ...cur,
                        name: value,
                        path: pathTouched ? cur.path : defaultPath(cur.kind, value),
                      }));
                    }}
                  />
                  <p className="text-xs text-muted-foreground">小写字母或中文开头，可用数字 / 连字符</p>
                </div>
              </div>
              <div className="grid gap-1.5">
                <Label>分类</Label>
                <Select
                  value={form.kind}
                  onValueChange={(v) => {
                    const next = v as KnowledgeKind;
                    setForm((cur) => ({
                      ...cur,
                      kind: next,
                      path: pathTouched ? cur.path : defaultPath(next, cur.name),
                    }));
                  }}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {ORDER.map((k) => (
                      <SelectItem key={k} value={k}>
                        {CATEGORY[k].label} · {CATEGORY[k].desc}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="kb-summary">一句话概述</Label>
                <Textarea
                  id="kb-summary"
                  rows={2}
                  className="resize-none"
                  placeholder="给人的一句话概述，展示在卡片上"
                  value={form.humanSummary}
                  onChange={(e) => setField("humanSummary", e.target.value)}
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="kb-desc">给 Agent 的检索线索</Label>
                <Textarea
                  id="kb-desc"
                  rows={3}
                  className="resize-none"
                  placeholder="什么时候该读这条？解决什么问题？"
                  value={form.description}
                  onChange={(e) => setField("description", e.target.value)}
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="grid gap-1.5">
                  <Label htmlFor="kb-tags">标签</Label>
                  <Input
                    id="kb-tags"
                    placeholder="方法论, 覆盖"
                    value={form.tags}
                    onChange={(e) => setField("tags", e.target.value)}
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="kb-skills">关联 Skill</Label>
                  <Input
                    id="kb-skills"
                    placeholder="recon-and-methodology"
                    value={form.relatedSkills}
                    onChange={(e) => setField("relatedSkills", e.target.value)}
                  />
                </div>
              </div>
              <div className="flex min-h-48 flex-col gap-1.5">
                <Label htmlFor="kb-body">正文（Markdown）</Label>
                <Textarea
                  id="kb-body"
                  className="min-h-48 flex-1 resize-none font-mono text-sm leading-relaxed"
                  placeholder={"## 一句话主张\n\n在这里扩充内容…"}
                  value={form.body}
                  onChange={(e) => setField("body", e.target.value)}
                />
              </div>
            </div>
            <SheetFooter className="flex-row justify-end gap-2 border-t px-4 py-3">
              <Button variant="outline" onClick={() => setEditorOpen(false)}>
                取消
              </Button>
              <Button onClick={() => void saveKnowledge()} disabled={saving}>
                {saving ? "保存中…" : "保存"}
              </Button>
            </SheetFooter>
          </SheetContent>
        </Sheet>
      </div>
    </PageShell>
  );
}

function CategoryChip({
  active,
  count,
  label,
  icon: Icon,
  onClick,
}: {
  active: boolean;
  count: number;
  label: string;
  icon: React.ElementType;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        "flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm transition-colors",
        active
          ? "border-primary bg-primary/10 text-primary"
          : "border-border bg-background text-muted-foreground hover:bg-muted",
      )}
    >
      <Icon className="h-3.5 w-3.5" />
      {label}
      <span className="text-xs opacity-60">{count}</span>
    </button>
  );
}

function KnowledgeCard({
  item,
  onOpen,
  onEdit,
  onDelete,
}: {
  item: KnowledgeItem;
  onOpen: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const cfg = CATEGORY[item.kind] ?? CATEGORY.index;
  const Icon = cfg.icon;
  return (
    <div className="group relative rounded-lg border bg-card transition-all hover:border-primary/40 hover:shadow-sm">
      <button type="button" onClick={onOpen} className="flex w-full flex-col p-4 text-left">
        <div className="mb-2 flex items-center justify-between gap-2 pr-14">
          <span className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
            <Icon className="h-3.5 w-3.5" />
            {cfg.label}
          </span>
          <Badge className={cn("border-0 text-xs", cfg.badge)}>{cfg.desc}</Badge>
        </div>
        <div className="font-medium leading-snug group-hover:text-primary">{item.title || item.name}</div>
        <p className="mt-2 line-clamp-3 text-sm leading-relaxed text-muted-foreground">
          {item.humanSummary || item.description}
        </p>
        {item.tags.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-1">
            {item.tags.slice(0, 4).map((t) => (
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
          aria-label={`编辑 ${item.title || item.name}`}
          title="编辑条目"
          className="rounded p-1 text-muted-foreground opacity-60 transition-opacity hover:bg-muted hover:text-foreground focus-visible:opacity-100 group-hover:opacity-100"
          onClick={onEdit}
        >
          <PencilIcon className="h-3.5 w-3.5" />
        </button>
        <button
          type="button"
          aria-label={`删除 ${item.title || item.name}`}
          title="删除条目"
          className="rounded p-1 text-muted-foreground opacity-60 transition-opacity hover:bg-destructive/10 hover:text-destructive focus-visible:opacity-100 group-hover:opacity-100"
          onClick={onDelete}
        >
          <Trash2Icon className="h-3.5 w-3.5" />
        </button>
      </div>
    </div>
  );
}
