"use client";

import * as React from "react";

import {
  DownloadIcon,
  FileIcon,
  FolderIcon,
  FolderPlusIcon,
  HardDriveIcon,
  RefreshCwIcon,
  SaveIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { fmtStamp } from "@/lib/time";
import type { WorkspaceEntry, WorkspaceFile } from "@/lib/types";
import { cn } from "@/lib/utils";

function fmtSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(1)} GB`;
}
function fmtTime(ms: number): string {
  return fmtStamp(ms);
}

// 文件类型只从名称推断（接口未返回 MIME/type 字段）；目录和无扩展名各自单独标注。
function fileKind(name: string, dir: boolean): string {
  if (dir) return "目录";
  const dot = name.lastIndexOf(".");
  const ext = dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
  if (!ext) return "文件";
  const map: Record<string, string> = {
    pdf: "PDF 文档",
    doc: "Word 文档",
    docx: "Word 文档",
    xls: "Excel 表格",
    xlsx: "Excel 表格",
    csv: "表格",
    ppt: "演示文稿",
    pptx: "演示文稿",
    png: "图片",
    jpg: "图片",
    jpeg: "图片",
    gif: "图片",
    svg: "图片",
    webp: "图片",
    mp4: "视频",
    mov: "视频",
    mp3: "音频",
    wav: "音频",
    zip: "压缩包",
    tar: "压缩包",
    gz: "压缩包",
    "7z": "压缩包",
    rar: "压缩包",
    json: "JSON",
    yaml: "YAML",
    yml: "YAML",
    toml: "TOML",
    xml: "XML",
    md: "Markdown",
    txt: "文本",
    log: "日志",
    py: "Python",
    js: "JavaScript",
    jsx: "JavaScript",
    ts: "TypeScript",
    tsx: "TypeScript",
    go: "Go",
    rs: "Rust",
    java: "Java",
    c: "C",
    cpp: "C++",
    sh: "Shell",
    sql: "SQL",
    html: "HTML",
    css: "CSS",
  };
  return map[ext] ?? ext.toUpperCase();
}

type EditState = {
  file: WorkspaceFile;
  content: string;
  dirty: boolean;
  saving: boolean;
};

export default function WorkspacePage() {
  const [path, setPath] = React.useState("");
  const [entries, setEntries] = React.useState<WorkspaceEntry[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [edit, setEdit] = React.useState<EditState | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<WorkspaceEntry | null>(null);
  const [mkdirOpen, setMkdirOpen] = React.useState(false);
  const [mkdirName, setMkdirName] = React.useState("");
  const uploadRef = React.useRef<HTMLInputElement>(null);

  const load = React.useCallback((p: string) => {
    setLoading(true);
    api
      .workspaceList(p)
      .then((r) => {
        setEntries(r.entries);
        setPath(r.path);
      })
      .catch((e) => toast.error(`读取目录失败：${(e as Error).message}`))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    load("");
  }, [load]);

  const crumbs = React.useMemo(() => {
    const parts = path ? path.split("/") : [];
    const acc: { name: string; path: string }[] = [{ name: "工作空间", path: "" }];
    let cur = "";
    for (const part of parts) {
      cur = cur ? `${cur}/${part}` : part;
      acc.push({ name: part, path: cur });
    }
    return acc;
  }, [path]);

  const openFile = (e: WorkspaceEntry) => {
    api
      .workspaceRead(e.path)
      .then((f) => setEdit({ file: f, content: f.content ?? "", dirty: false, saving: false }))
      .catch((err) => toast.error(`打开文件失败：${(err as Error).message}`));
  };

  const saveFile = () => {
    if (!edit) return;
    setEdit({ ...edit, saving: true });
    api
      .workspaceWrite(edit.file.path, edit.content)
      .then(() => {
        toast.success("已保存");
        setEdit((cur) => (cur ? { ...cur, dirty: false, saving: false } : cur));
        load(path);
      })
      .catch((err) => {
        toast.error(`保存失败：${(err as Error).message}`);
        setEdit((cur) => (cur ? { ...cur, saving: false } : cur));
      });
  };

  const del = (e: WorkspaceEntry) => {
    api
      .workspaceDelete(e.path)
      .then(() => {
        toast.success("已删除");
        load(path);
      })
      .catch((err) => toast.error(`删除失败：${(err as Error).message}`));
  };

  const doUpload = (files: FileList | null) => {
    if (!files || files.length === 0) return;
    api
      .workspaceUpload(path, Array.from(files))
      .then((r) => {
        toast.success(`已上传 ${r.uploaded} 个文件`);
        load(path);
      })
      .catch((err) => toast.error(`上传失败：${(err as Error).message}`))
      .finally(() => {
        if (uploadRef.current) uploadRef.current.value = "";
      });
  };

  const doMkdir = () => {
    const name = mkdirName.trim();
    if (!name) return;
    const target = path ? `${path}/${name}` : name;
    api
      .workspaceMkdir(target)
      .then(() => {
        toast.success("已创建目录");
        setMkdirOpen(false);
        setMkdirName("");
        load(path);
      })
      .catch((err) => toast.error(`创建失败：${(err as Error).message}`));
  };

  return (
    <PageShell mode="scroll">
      <div className="flex flex-col gap-4">
        {/* 头部：面包屑 + 操作 */}
        <PageHeader
          title="工作空间"
          description="文件、成员与任务资源"
          scope="GLOBAL"
          icon={<HardDriveIcon />}
          actions={
            <div className="flex items-center gap-2">
              <Button variant="outline" size="sm" onClick={() => setMkdirOpen(true)}>
                <FolderPlusIcon /> 新建文件夹
              </Button>
              <Button variant="outline" size="sm" onClick={() => uploadRef.current?.click()}>
                <UploadIcon /> 上传
              </Button>
              <Button variant="ghost" size="icon" className="size-8" onClick={() => load(path)} title="刷新">
                <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} />
              </Button>
              <input
                ref={uploadRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => doUpload(e.target.files)}
              />
            </div>
          }
        />

        {/* 归并警告条：此页没有侧栏入口，属待归并的孤儿页（设计稿 B13）。 */}
        <div className="border-tone-amber/40 bg-tone-amber/5 text-tone-amber flex items-start gap-2 rounded-lg border px-3 py-2 text-xs leading-relaxed">
          <HardDriveIcon className="mt-0.5 size-3.5 shrink-0" />
          <span>
            工作空间是独立文件区，侧栏没有直达入口——正式动线在任务详情的「资产与证据」里。
            本页仅供直访兜底，所有操作仍受任务作用域约束。
          </span>
        </div>

        {/* 面包屑 */}
        <div className="flex min-w-0 flex-wrap items-center gap-1 text-sm">
          {crumbs.map((c, i) => (
            <React.Fragment key={c.path}>
              {i > 0 && <span className="text-muted-foreground">/</span>}
              <button
                type="button"
                onClick={() => load(c.path)}
                className={cn(
                  "max-w-[160px] truncate rounded px-1.5 py-0.5 hover:bg-accent",
                  i === crumbs.length - 1 ? "text-foreground font-medium" : "text-muted-foreground",
                )}
              >
                {c.name}
              </button>
            </React.Fragment>
          ))}
        </div>

        {/* 指标卡：只展示当前列表数据能真实算出的量。成员 / 关联任务无接口字段，
            不编造数字，明确标「—」并在 hint 里点明缺失字段（设计稿 B13）。 */}
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Card size="sm" className="gap-1">
            <CardContent>
              <p className="text-muted-foreground text-xs">文件数</p>
              <p className="text-lg font-semibold tabular-nums">{entries.filter((e) => !e.dir).length}</p>
              <p className="text-muted-foreground text-xs">当前目录</p>
            </CardContent>
          </Card>
          <Card size="sm" className="gap-1">
            <CardContent>
              <p className="text-muted-foreground text-xs">成员数</p>
              <p className="text-muted-foreground text-lg font-semibold">—</p>
              <p className="text-muted-foreground text-xs" title="工作空间接口未返回成员列表">
                接口未提供成员数据
              </p>
            </CardContent>
          </Card>
          <Card size="sm" className="gap-1">
            <CardContent>
              <p className="text-muted-foreground text-xs">关联任务数</p>
              <p className="text-muted-foreground text-lg font-semibold">—</p>
              <p className="text-muted-foreground text-xs" title="WorkspaceEntry 无 task 关联字段">
                接口未提供关联任务字段
              </p>
            </CardContent>
          </Card>
          <Card size="sm" className="gap-1">
            <CardContent>
              <p className="text-muted-foreground text-xs">存储用量</p>
              <p className="text-lg font-semibold tabular-nums">
                {fmtSize(entries.reduce((sum, e) => sum + (e.dir ? 0 : e.size), 0))}
              </p>
              <p className="text-muted-foreground text-xs">当前目录文件合计</p>
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>名称</TableHead>
                  <TableHead className="w-28">类型</TableHead>
                  <TableHead className="w-28 text-center">大小</TableHead>
                  <TableHead className="w-40">修改时间</TableHead>
                  <TableHead className="w-32">关联任务</TableHead>
                  <TableHead className="w-24 text-center">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {entries.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={6} className="text-muted-foreground py-10 text-center text-sm">
                      {loading ? "加载中…" : "空目录"}
                    </TableCell>
                  </TableRow>
                )}
                {entries.map((e) => (
                  <TableRow key={e.path}>
                    <TableCell>
                      <button
                        type="button"
                        onClick={() => (e.dir ? load(e.path) : openFile(e))}
                        className="flex items-center gap-2 text-left hover:underline"
                      >
                        {e.dir ? (
                          <FolderIcon className="size-4 shrink-0 text-tone-blue" />
                        ) : (
                          <FileIcon className="text-muted-foreground size-4 shrink-0" />
                        )}
                        <span className="truncate font-mono text-sm">{e.name}</span>
                      </button>
                    </TableCell>
                    <TableCell className="text-muted-foreground text-xs">{fileKind(e.name, e.dir)}</TableCell>
                    <TableCell className="text-muted-foreground text-center font-mono text-xs">
                      {e.dir ? "—" : fmtSize(e.size)}
                    </TableCell>
                    <TableCell className="text-muted-foreground text-xs">{fmtTime(e.mtime)}</TableCell>
                    <TableCell className="text-muted-foreground text-xs" title="工作空间文件接口未返回关联任务信息">
                      —
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center justify-end gap-1">
                        {!e.dir && (
                          <Button
                            variant="ghost"
                            size="icon"
                            className="size-7"
                            title="下载"
                            onClick={() =>
                              api
                                .workspaceDownload(e.path)
                                .catch((err) => toast.error(`下载失败：${(err as Error).message}`))
                            }
                          >
                            <DownloadIcon className="size-3.5" />
                          </Button>
                        )}
                        <Button
                          variant="ghost"
                          size="icon"
                          className="text-destructive size-7"
                          title="删除"
                          onClick={() => setDeleteTarget(e)}
                        >
                          <Trash2Icon className="size-3.5" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        {/* 文件查看 / 编辑 */}
        <Sheet open={edit !== null} onOpenChange={(o) => !o && setEdit(null)}>
          <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-2xl">
            {edit && (
              <>
                <SheetHeader className="border-b p-4">
                  <SheetTitle className="flex items-center gap-2 truncate font-mono text-sm">
                    <FileIcon className="size-4 shrink-0" />
                    <span className="truncate" title={edit.file.path}>
                      {edit.file.path}
                    </span>
                  </SheetTitle>
                  <span className="text-muted-foreground text-xs">{fmtSize(edit.file.size)}</span>
                </SheetHeader>

                {edit.file.binary || edit.file.too_large ? (
                  <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
                    <p className="text-muted-foreground text-sm">
                      {edit.file.too_large ? "文件过大，不支持在线预览/编辑。" : "二进制文件，不支持在线预览/编辑。"}
                    </p>
                    <Button variant="outline" onClick={() => api.workspaceDownload(edit.file.path)}>
                      <DownloadIcon /> 下载文件
                    </Button>
                  </div>
                ) : (
                  <>
                    <div className="min-h-0 flex-1 p-3">
                      <Textarea
                        value={edit.content}
                        onChange={(ev) => setEdit({ ...edit, content: ev.target.value, dirty: true })}
                        spellCheck={false}
                        className="h-full min-h-[50vh] resize-none font-mono text-xs leading-relaxed"
                      />
                    </div>
                    <SheetFooter className="flex-row items-center justify-between border-t p-3">
                      <span className="text-muted-foreground text-xs">{edit.dirty ? "未保存的修改" : "已同步"}</span>
                      <div className="flex gap-2">
                        <Button variant="outline" onClick={() => api.workspaceDownload(edit.file.path)}>
                          <DownloadIcon /> 下载
                        </Button>
                        <Button onClick={saveFile} disabled={!edit.dirty || edit.saving}>
                          <SaveIcon /> {edit.saving ? "保存中…" : "保存"}
                        </Button>
                      </div>
                    </SheetFooter>
                  </>
                )}
              </>
            )}
          </SheetContent>
        </Sheet>

        {/* 新建文件夹 */}
        <Dialog open={mkdirOpen} onOpenChange={setMkdirOpen}>
          <DialogContent className="sm:max-w-sm">
            <DialogHeader>
              <DialogTitle>新建文件夹</DialogTitle>
            </DialogHeader>
            <Input
              autoFocus
              value={mkdirName}
              onChange={(e) => setMkdirName(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && doMkdir()}
              placeholder="文件夹名称"
            />
            <DialogFooter>
              <Button variant="outline" onClick={() => setMkdirOpen(false)}>
                取消
              </Button>
              <Button onClick={doMkdir} disabled={!mkdirName.trim()}>
                创建
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
        <ConfirmDialog
          open={deleteTarget !== null}
          onOpenChange={(open) => {
            if (!open) setDeleteTarget(null);
          }}
          title="删除文件"
          description={`确认删除 ${deleteTarget?.dir ? "目录" : "文件"} “${deleteTarget?.name ?? ""}”？${deleteTarget?.dir ? "（含其下所有内容）" : ""}`}
          confirmLabel="删除"
          onConfirm={async () => {
            if (deleteTarget) del(deleteTarget);
          }}
        />
      </div>
    </PageShell>
  );
}
