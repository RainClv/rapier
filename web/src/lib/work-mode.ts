/** 工作模式：渗透测试 / 代码审计两套界面身份。与会话令牌独立，仅用于记住上次选择。 */
export const WORK_MODE_KEY = "rapier.work-mode";
export type WorkMode = "pentest" | "codeaudit";

export function workModeDestination(mode: WorkMode): string {
  return mode === "codeaudit" ? "/codeaudit" : "/dashboard";
}

/**
 * 读取用户选定的工作模式。未选或读取失败时默认渗透测试。
 *
 * 登录成功后用它直奔所选工作台（模式选择已前置到登录之前）。SSR / 静态导出
 * 阶段没有 window，返回默认值——它只用于跳转目标，不参与渲染输出，不会造成
 * hydration 不一致。
 */
export function getWorkMode(): WorkMode {
  if (typeof window === "undefined") return "pentest";
  try {
    return window.localStorage.getItem(WORK_MODE_KEY) === "codeaudit" ? "codeaudit" : "pentest";
  } catch {
    return "pentest";
  }
}
