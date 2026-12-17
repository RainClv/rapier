"use client";

import { useEffect } from "react";

// 兼容旧路由：技能文件管理已并入 /skills 的文件视图（#files）。
// 静态导出下用客户端跳转，保留旧书签/外部链接可用。
export default function SystemSkillsRedirect() {
  useEffect(() => {
    window.location.replace("/skills#files");
  }, []);

  return null;
}
