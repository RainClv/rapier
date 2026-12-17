"use client";

import { useEffect } from "react";

// 兼容旧路由：技能图谱已并入 /skills 的图谱视图（#atlas）。
// 静态导出下用客户端跳转，保留旧书签/外部链接可用。
export default function SkillAtlasRedirect() {
  useEffect(() => {
    window.location.replace("/skills#atlas");
  }, []);

  return null;
}
