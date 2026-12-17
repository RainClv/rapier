"use client";

import * as React from "react";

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
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/**
 * ConfirmDialog —— 全站统一的二次确认。
 *
 * 替代 9 处散落的原生 `window.confirm`：原生弹窗样式无法主题化、在 iframe/移动端
 * 行为不一致、也无法把"不可撤销"的危险语义做出来。这里用项目已有的 AlertDialog
 * 承载同样的问题文本，并且支持 `danger` 把确认按钮标成破坏性样式。
 *
 * 用法（把原来的 `if (!confirm(...)) return` 换成状态驱动）：
 *   const [pending, setPending] = React.useState<string | null>(null);
 *   <ConfirmDialog
 *     open={pending !== null}
 *     onOpenChange={(open) => !open && setPending(null)}
 *     title="终止会话"
 *     description={`终止会话「${pending}」？不可撤销。`}
 *     confirmLabel="终止"
 *     danger
 *     onConfirm={() => { doTerminate(pending); setPending(null); }}
 *   />
 */
export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel = "确认",
  cancelLabel = "取消",
  danger = true,
  busy = false,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: React.ReactNode;
  description?: React.ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void | Promise<void>;
}) {
  const [working, setWorking] = React.useState(false);
  const locked = busy || working;

  return (
    <AlertDialog open={open} onOpenChange={(next) => !locked && onOpenChange(next)}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          {description ? <AlertDialogDescription>{description}</AlertDialogDescription> : null}
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={locked}>{cancelLabel}</AlertDialogCancel>
          <AlertDialogAction
            disabled={locked}
            className={cn(danger && buttonVariants({ variant: "destructive" }))}
            onClick={async (event) => {
              event.preventDefault();
              if (locked) return;
              setWorking(true);
              try {
                await onConfirm();
                onOpenChange(false);
              } finally {
                setWorking(false);
              }
            }}
          >
            {locked ? "处理中…" : confirmLabel}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
