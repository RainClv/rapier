// Real backend client. /api/* is proxied to the Go backend (next.config rewrites).
// Returns the domain types in lib/types.ts. Shapes match the backend handlers;
// a few fields the backend serializes differently (e.g. created_at as a unix int)
// are passed through and formatted at the call site.

import type { ChatMention } from "@/lib/chat-mentions";
import type {
  ActiveFindingRetest,
  Activity,
  Agent,
  AgentDetail,
  AgentTrigger,
  ArchiveBatchItem,
  Asset,
  AssetInterceptRule,
  AssetInterceptRuleInput,
  AssetTreeNode,
  Audit,
  AuditCandidate,
  AuditCandidateInput,
  AuditCandidateStats,
  AuditChainResult,
  AuditOrphanReport,
  AuditReport,
  AuditReportInput,
  AuditReportWithTask,
  AuditScan,
  AuditScanProgress,
  AuditTask,
  AuditVerifyResult,
  Authorization,
  AuthorizationResponse,
  AuthStatus,
  BatchCategoryItem,
  BatchControlItem,
  C2Beacon,
  C2CommandLogEvent,
  C2Listener,
  C2Result,
  C2ResultBody,
  C2Task,
  ChatAttachment,
  CommandRecord,
  Company,
  CompanyScopeMutation,
  CompanyScopeRule,
  Conversation,
  DeleteTaskOptions,
  DeleteTaskResult,
  Edge,
  EvidenceBodyPreview,
  ExplorationNodePage,
  ExplorationNodeQuery,
  Finding,
  FindingAssetTree,
  FindingDeepenResponse,
  FindingGroupsPage,
  FindingQuery,
  FindingRetest,
  FindingStats,
  FindingStatus,
  FindingsPage,
  FindingTraffic,
  FindingTrafficDetail,
  FrontierProjection,
  GlobalGuardStatus,
  GovernanceEvent,
  GovernanceVerify,
  IntentAsset,
  InterceptApprovalFilter,
  InterceptApprovalRow,
  InterceptDetail,
  InterceptPending,
  InterceptRule,
  JudgeConfig,
  JudgeUsage,
  KBIntelFetchResult,
  KBIntelItem,
  KBQueryResult,
  KBStats,
  KnowledgeDetail,
  KnowledgeItem,
  KnowledgeWrite,
  LLMPoolStatus,
  LLMProfile,
  LLMRecordDetail,
  LLMRecordItem,
  LLMRetryOverride,
  LLMRetryPolicy,
  LLMTask,
  LLMVerifyBatchResult,
  MCPServer,
  MCPTool,
  MissingSkill,
  ModelPrice,
  ModelTokenStat,
  MonitorOverview,
  NoaCompactionStats,
  NoaGCSummary,
  NotificationChannel,
  NotificationDelivery,
  NotificationFilter,
  NotificationMeta,
  PayloadCatalogue,
  PostexArtifact,
  PostexCredential,
  PostexEntry,
  PostexFoothold,
  PostexLoot,
  PostexSession,
  PostexSummary,
  PostexWebshell,
  PromptVar,
  PromptVersion,
  RenderedPayload,
  ReportRegenBatchRequest,
  ReportRegenBatchResult,
  ReportRegenBatchStatus,
  ReproductionShotMeta,
  ReproductionStep,
  RuleChange,
  RuleVersion,
  SessionTokenUsage,
  Settings,
  Severity,
  SkillCall,
  SkillItem,
  SrcPreset,
  SrcSource,
  Stats,
  StorageGCSummary,
  TargetInfo,
  Task,
  TaskArchive,
  TaskArchivePage,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskCategory,
  TaskConstraint,
  TaskGoal,
  TaskKnowledge,
  TaskLiveness,
  TaskLLMResolutions,
  TaskNode,
  TaskScopeRow,
  TaskTemplate,
  TemplateFillRequest,
  TemplateFillResult,
  TokenTotal,
  TokenUsage,
  Tool,
  ToolStat,
  TrafficDetail,
  TrafficEvidenceRef,
  TrafficEvidenceRole,
  TrafficHost,
  TrafficResp,
  UpdateCheck,
  UsageStats,
  WorkspaceFile,
  WorkspaceListing,
} from "@/lib/types";

function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("rapier_token");
}

/**
 * redirectOn401: 默认 true（业务请求 401 → 清 token 并跳登录页）。
 * 登录接口传 false：凭据错误时保留页面，让登录页自己展示「认证失败」序列，
 * 否则 401 的强制跳转会把刚渲染的失败提示整页冲掉。
 */
export async function http<T>(path: string, init?: RequestInit, opts?: { redirectOn401?: boolean }): Promise<T> {
  const token = getToken();
  const r = await fetch(`/api${path}`, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (r.status === 401) {
    if (opts?.redirectOn401 !== false && typeof window !== "undefined") {
      localStorage.removeItem("rapier_token");
      document.cookie = "rapier_token=; path=/; max-age=0";
      window.location.href = "/login";
    }
    throw new Error("未授权");
  }
  // 428 = 仍在用出厂默认密码。后端对业务接口一律拦下，前端据此强制跳改密页。
  // 走整页跳转而不是软提示：默认密码下放行任何业务操作都不该被默许。
  if (r.status === 428) {
    if (typeof window !== "undefined" && window.location.pathname !== "/change-password") {
      window.location.href = "/change-password";
    }
    throw new Error("仍在使用默认密码，请先修改密码");
  }
  if (!r.ok) {
    const fallback = `${init?.method ?? "GET"} ${path}: ${r.status}`;
    let message = fallback;
    try {
      const payload = (await r.json()) as { error?: unknown };
      if (typeof payload.error === "string" && payload.error.trim()) {
        message = payload.error.trim();
      }
    } catch {
      // Keep the status-based fallback for empty or non-JSON error responses.
    }
    throw new Error(message);
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

// sseUrl builds a URL for Server-Sent Events streams.
//
// Production (static export / Docker): the Go backend serves the web UI *and* the
// SSE streams on the same port, so we default to a same-origin (relative) URL.
// This is what makes reverse-proxy deploys work: a page loaded from
// https://<domain>/ connects to https://<domain>/api/..., which the proxy forwards
// to the backend — no need to expose :8091 publicly. Hardcoding :8091 here used to
// break exactly that (https://<domain>:8091/... is unreachable when only 443 is open).
//
// Dev (next dev): SSE must NOT go through the Next.js `/api` rewrite — that proxy
// buffers the streamed response, so event frames never reach the browser (the
// EventSource opens but receives 0 messages). So in dev only we connect straight
// to the Go backend on :8091, whose CORS is open.
//
// Override either default with NEXT_PUBLIC_SSE_BASE (set it to "" to force same-origin).
// Token is appended as ?token= because SSE can't carry cookies cross-origin.
export function sseUrl(path: string): string {
  const base =
    process.env.NEXT_PUBLIC_SSE_BASE ??
    (process.env.NODE_ENV !== "production" && typeof window !== "undefined"
      ? `${window.location.protocol}//${window.location.hostname}:8091`
      : "");
  // 同源时 rely on rapier_token cookie：JWT 不进 URL，避免被代理日志、浏览器历史
  // 与 Referer 泄露。只有跨源（dev 直连 :8091 或显式配置 SSE_BASE）才需要 token 参数。
  const crossOrigin =
    typeof window !== "undefined" &&
    base !== "" &&
    new URL(base, window.location.href).origin !== window.location.origin;
  const token = crossOrigin ? getToken() : "";
  if (!token) return `${base}${path}`;
  const sep = path.includes("?") ? "&" : "?";
  return `${base}${path}${sep}token=${encodeURIComponent(token)}`;
}

const get = <T>(p: string) => http<T>(p);
const post = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const patch = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined });
const del = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "DELETE", body: body ? JSON.stringify(body) : undefined });

// Go serializes nil slices as JSON null — coerce to [].
const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];
const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${encodeURIComponent(task)}` : "");

// findingFilterParams 把发现页的筛选条件序列化成 query string。列表 / 分组 /
// 资产树 / 导出共用同一份,新增筛选项只改这里(后端也只解析这一份)。
function findingFilterParams(q: Omit<FindingQuery, "page" | "pageSize">): URLSearchParams {
  const p = new URLSearchParams();
  if (q.severity && q.severity !== "all") p.set("severity", q.severity);
  if (q.status && q.status !== "all") p.set("status", q.status);
  if (q.vulnclass && q.vulnclass !== "all") p.set("vulnclass", q.vulnclass);
  if (q.task && q.task !== "all") p.set("task_id", q.task);
  if (q.query?.trim()) p.set("q", q.query.trim());
  if (q.sort) p.set("sort", q.sort);
  if (q.reportState && q.reportState !== "all") p.set("report_state", q.reportState);
  if (q.assetScope) p.set("asset_scope", q.assetScope);
  return p;
}

function interceptPageQuery(page: number, size: number, filter: InterceptApprovalFilter) {
  const query = new URLSearchParams({ page: String(page), size: String(size) });
  if (filter.status) query.set("status", filter.status);
  if (filter.decision_source) query.set("decision_source", filter.decision_source);
  return query.toString();
}

export const api = {
  // 后端应用版本号（release 时由 ldflags 注入，默认 "dev"）。
  health: () => get<{ ok: boolean; service: string; version: string }>("/health"),

  // ---- auth ----
  authStatus: () => get<AuthStatus>("/auth/status"),
  login: (username: string, password: string) =>
    http<{ token: string; username: string; must_change: boolean }>(
      "/auth/login",
      { method: "POST", body: JSON.stringify({ username, password }) },
      { redirectOn401: false },
    ),
  initPassword: (password: string) => post<{ token: string; username: string }>("/auth/init", { password }),
  changePassword: (oldPassword: string, newPassword: string) =>
    post<{ ok: boolean; token: string; username: string }>("/auth/change-password", {
      old_password: oldPassword,
      new_password: newPassword,
    }),
  me: () => get<{ username: string; must_change: boolean }>("/auth/me"),

  // ---- monitor (SRC pipeline) ----
  monitorOverview: () => get<MonitorOverview>("/monitor/overview"),
  monitorCursor: () => get<{ cursor: number }>("/monitor/cursor"),

  // ---- SRC platform sources ----
  srcListSources: () => get<{ sources: SrcSource[]; presets: SrcPreset[] }>("/src/sources"),
  srcSeedPresets: () => post<{ added: number }>("/src/sources/presets"),
  srcSyncNow: (id: number) => post<{ ok: boolean; error?: string; source?: SrcSource }>(`/src/sources/${id}/sync`),
  srcSubmitScope: (id: number, text: string) =>
    post<{
      ok: boolean;
      accepted?: number;
      rejected?: number;
      task_id?: string;
      skipped?: boolean;
      reason?: string;
    }>(`/src/sources/${id}/scope`, { text }),
  srcSaveSource: (body: {
    name: string;
    display_name?: string;
    base_url?: string;
    adapter?: string;
    poll_interval_sec?: number;
    enabled?: boolean;
    auth_secret?: string;
    clear_auth?: boolean;
    api_token?: string;
    clear_api_token?: boolean;
    filing_nos?: string;
  }) => post<{ id: number }>("/src/sources", body),
  srcDeleteSource: (id: number) => del<{ ok: boolean }>(`/src/sources/${id}`),

  // 平台公告 + 安全动态：公告（tab=announcement）是规则变更的唯一入口，
  // 安全动态（tab=security）是漏洞分析/AI 攻防/供应链情报，signals 是零 LLM 确定性标签。
  // 后端落库并算好 new / rule_alerts / intel，前端不再自己判断"新旧"。
  srcAnnouncements: (id: number, refresh?: boolean) =>
    get<{
      ok: boolean;
      error?: string;
      cached: boolean;
      fetched_at: string;
      new_count: number;
      items: {
        ext_id: string;
        title: string;
        url: string;
        excerpt: string;
        rule_hit: boolean;
        category: string;
        signals?: string[];
        new: boolean;
        first_seen_at: string;
      }[];
      rule_alerts: {
        ext_id: string;
        title: string;
        url: string;
        excerpt: string;
        rule_hit: boolean;
        new: boolean;
        first_seen_at: string;
      }[];
      intel: {
        ext_id: string;
        title: string;
        url: string;
        excerpt: string;
        signals: string[];
        new: boolean;
        first_seen_at: string;
      }[];
      intel_new: number;
    }>(`/src/sources/${id}/announcements${refresh ? "?refresh=1" : ""}`),
  // 资产候选池：证书透明日志 + 平台记录过的域名。只是建议，勾选后才进报备。
  srcAssetCandidates: (id: number, root?: string, refresh?: boolean) =>
    get<{
      root: string;
      fetched_at: string;
      cached: boolean;
      notes?: string[];
      candidates: {
        host: string;
        source: string;
        note?: string;
        paused: boolean;
        filed: boolean;
        rank: number;
      }[];
    }>(`/src/sources/${id}/assets/candidates?root=${encodeURIComponent(root ?? "")}${refresh ? "&refresh=1" : ""}`),

  // ---- tasks ----
  tasks: () =>
    get<{ tasks: Task[]; active: string }>("/tasks").then((r) => ({ tasks: arr(r.tasks), active: r.active ?? "" })),
  task: (id: string) => get<Task>(`/tasks/${encodeURIComponent(id)}`),
  // P1-2 来源知识撤销：GET 看两个方向与影响面，POST/DELETE 撤销/恢复。
  taskKnowledge: (id: string) => get<TaskKnowledge>(`/tasks/${encodeURIComponent(id)}/knowledge`),
  revokeTaskKnowledge: (id: string, reason: string) =>
    post<TaskKnowledge>(`/tasks/${encodeURIComponent(id)}/knowledge/revoke`, { reason }),
  restoreTaskKnowledge: (id: string) => del<TaskKnowledge>(`/tasks/${encodeURIComponent(id)}/knowledge/revoke`),
  createTask: (input: {
    name?: string;
    categoryId?: number;
    description: string;
    goal: string;
    llmProfileIds?: number[];
    sourceTaskIds?: string[];
    companyIds?: number[];
    timeoutSeconds?: number;
    seedFirstIntent?: boolean;
    planHeartbeatSeconds?: number;
    coverageEnabled?: boolean;
    interceptRules?: AssetInterceptRuleInput[];
    execMode?: "safe" | "scan" | "active" | "full";
    objectiveMode?: "reach" | "coverage"; // 达成型/覆盖型；缺省 reach
    authzWindowStart?: string | null;
    authzWindowEnd?: string | null;
  }) =>
    post<Task>("/tasks", {
      name: input.name ?? "",
      category_id: input.categoryId ?? null,
      description: input.description,
      goal: input.goal,
      llm_profile_ids: input.llmProfileIds ?? [],
      source_task_ids: input.sourceTaskIds ?? [],
      company_ids: input.companyIds ?? [],
      timeout_seconds: input.timeoutSeconds ?? 0,
      seed_first_intent: input.seedFirstIntent ?? false,
      plan_heartbeat_seconds: input.planHeartbeatSeconds ?? 0, // 0 = 后端归一到默认 600(10min)
      coverage_enabled: input.coverageEnabled ?? true, // 默认开;false=关闭资产覆盖度功能
      intercept_rules: input.interceptRules ?? [], // 任务级资产拦截规则
      exec_mode: input.execMode ?? "full", // 缺省=完整模式，与升级前行为一致
      objective_mode: input.objectiveMode ?? "reach", // 缺省=达成型，与升级前行为一致
      authz_window_start: input.authzWindowStart ?? null, // G3 授权时间窗;null=不限
      authz_window_end: input.authzWindowEnd ?? null,
    }),
  taskCategories: () => get<{ categories: TaskCategory[] }>("/task-categories").then((r) => arr(r.categories)),
  updateTask: (id: string, input: { name?: string; pinned?: boolean }) => patch<Task>(`/tasks/${id}`, input),
  renameTask: (id: string, name: string) => patch<Task>(`/tasks/${id}`, { name }),
  pinTask: (id: string, pinned: boolean) => patch<Task>(`/tasks/${id}`, { pinned }),
  // G3：授权时间窗设置/续期。两端 null=清除（不限）；续期=推后 authz_window_end。
  updateTaskAuthzWindow: (
    id: string,
    input: { authz_window_start?: string | null; authz_window_end?: string | null },
  ) => put<Task>(`/tasks/${encodeURIComponent(id)}/authz-window`, input),
  createTaskCategory: (name: string) => post<TaskCategory>("/task-categories", { name }),
  renameTaskCategory: (id: number, name: string) => patch<TaskCategory>(`/task-categories/${id}`, { name }),
  deleteTaskCategory: (id: number) => del<{ deleted: number }>(`/task-categories/${id}`),
  updateTaskCategory: (taskId: string, categoryId?: number) =>
    patch<Task>(`/tasks/${taskId}/category`, { category_id: categoryId ?? null }),
  // categoryId 省略/undefined = 移出分类（后端收到 null）
  updateTasksCategory: (taskIds: string[], categoryId?: number) =>
    post<{ items: BatchCategoryItem[]; category: TaskCategory | null }>("/tasks/category/batch", {
      task_ids: taskIds,
      category_id: categoryId ?? null,
    }),
  taskTemplates: () => get<{ templates: TaskTemplate[] }>("/task-templates").then((r) => arr(r.templates)),
  createTaskTemplate: (
    input: Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">,
  ) => post<TaskTemplate>("/task-templates", input),
  updateTaskTemplate: (
    id: number,
    input: Partial<Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">>,
  ) => patch<TaskTemplate>(`/task-templates/${id}`, input),
  deleteTaskTemplate: (id: number) => del<{ deleted: number }>(`/task-templates/${id}`),
  updateTaskLLMProfiles: (id: string, llmProfileIds: number[], activeLLMProfileId?: number) =>
    put<{
      id: string;
      llm_profile_ids: number[];
      active_llm_profile_id?: number;
      llm_failover_state: string;
      reopened_intents: number;
      switch_event?: Activity;
    }>(`/tasks/${id}/llm`, {
      llm_profile_ids: llmProfileIds,
      active_llm_profile_id: activeLLMProfileId ?? null,
    }),
  deleteTask: (id: string, options: DeleteTaskOptions) => del<DeleteTaskResult>(`/tasks/${id}`, options),
  controlTask: (id: string, action: "pause" | "resume") =>
    post<{ id: string; paused: boolean; queued: boolean; status: string }>(`/tasks/${id}/control`, { action }),
  controlTasksBatch: (taskIds: string[], action: "pause" | "resume") =>
    post<{ items: BatchControlItem[] }>("/tasks/control/batch", { task_ids: taskIds, action }),
  taskArchives: (input?: { page?: number; size?: number; q?: string; state?: string }) => {
    const query = new URLSearchParams();
    query.set("page", String(input?.page ?? 1));
    query.set("size", String(input?.size ?? 20));
    if (input?.q) query.set("q", input.q);
    if (input?.state) query.set("state", input.state);
    return get<TaskArchivePage>(`/task-archives?${query.toString()}`).then((response) => ({
      ...response,
      items: arr(response.items),
    }));
  },
  taskArchive: (id: number) => get<TaskArchive>(`/task-archives/${id}`),
  archiveTask: (id: string) => post<TaskArchive>(`/tasks/${id}/archive`),
  archiveTasks: (taskIds: string[]) =>
    post<{ items: ArchiveBatchItem[] }>("/tasks/archive/batch", { task_ids: taskIds }),
  restoreTaskArchive: (id: number) => post<TaskArchive>(`/task-archives/${id}/restore`),
  restoreTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/restore/batch", { archive_ids: archiveIds }),
  deleteTaskArchive: (id: number) => del<TaskArchive>(`/task-archives/${id}`),
  deleteTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/delete/batch", { archive_ids: archiveIds }),
  controlIntent: (
    taskId: string,
    intentId: string,
    action: "pause" | "resume" | "cancel",
    reason?: string,
    // cancel 专用:soft(默认,假删除,意图置 deleted + 记删除原因)| hard(真删除,级联移除独占子孙)。
    mode?: "soft" | "hard",
  ) =>
    post<{
      id: number;
      state: "paused" | "open" | "deleted" | "";
      deleted?: { intents: number; facts: number; findings: number; activities: number };
    }>(`/tasks/${taskId}/intents/${intentId}/control`, { action, reason: reason ?? "", mode: mode ?? "soft" }),
  sendWorkerMessage: (taskId: string, intentId: string, message: string, requestId: string) =>
    post<{
      id: number;
      state: "running";
      accepted: true;
      request_id: string;
    }>(`/tasks/${taskId}/intents/${intentId}/messages`, { message, request_id: requestId }),
  taskLLMResolution: (id: string) => get<TaskLLMResolutions>(`/tasks/${id}/llm/resolution`),
  // 重跑一条没跑成功的意图(blocked/exhausted/stopped)：置回 open，worker 会重新认领、从头再跑。
  rerunIntent: (taskId: string, intentId: string) =>
    post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/${intentId}/rerun`),
  // 批量重跑本任务全部 blocked 意图（一次网络/LLM 断连导致多条 blocked 时一键全部重试）。
  rerunBlocked: (taskId: string) => post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/rerun-blocked`),
  setActive: (id: string) => post<{ active: string }>("/active", { id }),
  // ---- stats ----
  stats: (task?: string) => get<Stats>(`/stats${tq(task)}`),
  // 资产测试覆盖度(粗估，供参考)：范围内资产被 fact 碰过的占比 + 按类型的 总数/已测。
  taskCoverage: (id: string) =>
    get<{
      enabled: boolean; // 资产覆盖度功能是否开启；false 时其余字段为零值
      scope_rows: number;
      denominator: number;
      tested: number;
      pct: number | null;
      by_type: { type: string; total: number; tested: number }[];
    }>(`/tasks/${id}/coverage`),
  // 资产探索树：扁平节点数组，前端按 parent 组树。含 tested/in_scope/发现数/快照状态。
  taskAssetTree: (id: string) => get<AssetTreeNode[]>(`/tasks/${id}/asset-tree`),
  // 控制平面人类投影（coverage 模式）：探索前沿的收敛状态/盲区聚合/同源下一步建议。
  // reach 模式返回 enabled=false，前端据此隐藏相关卡片。
  taskFrontier: (id: string) => get<FrontierProjection>(`/tasks/${id}/frontier`),
  // 方法学 checklist（v4 P1）：43 phase × facts/intents 覆盖状态。
  taskChecklist: (id: string) =>
    get<{
      items: {
        id: string;
        label: string;
        group: string;
        weight: number;
        facts: number;
        intents: number;
        status: string;
      }[];
      total: number;
      covered: number;
      attempted: number;
      uncovered: number;
      high_value_gaps: string[];
      high_value_note: string;
    }>(`/tasks/${id}/checklist`),
  // 从 checklist 缺口催 planner 补某个手法：写 hint 唤醒下一轮规划，不直接打目标。
  taskChecklistChase: (id: string, phaseID: string) =>
    post<{ id: number; created: boolean; status: string; text: string }>(`/tasks/${id}/checklist/chase`, {
      phase_id: phaseID,
    }),
  // 一键催办全部高价值缺口（weight>=3 且无结论）。
  taskChecklistChaseHighValue: (id: string) =>
    post<{ chased: string[]; skipped: string[]; created: number; note: string }>(
      `/tasks/${id}/checklist/chase-high-value`,
      {},
    ),
  // 当前 scope 视图（v4 P1）：执行档位/阶段/授权窗/范围规则反向暴露。
  taskScopeView: (id: string) => get<Record<string, unknown>>(`/tasks/${id}/scope-view`),
  // 后渗透账本（默认关闭，未启用时 enabled=false，前端只显示空态）。
  postexSummary: (id: string) => get<PostexSummary>(`/tasks/${id}/postex`),
  postexSessions: (id: string) => get<{ items: PostexSession[] }>(`/tasks/${id}/postex/sessions`),
  postexCredentials: (id: string) => get<{ items: PostexCredential[] }>(`/tasks/${id}/postex/credentials`),
  postexFootholds: (id: string) => get<{ items: PostexFoothold[] }>(`/tasks/${id}/postex/footholds`),
  postexLoot: (id: string) => get<{ items: PostexLoot[] }>(`/tasks/${id}/postex/loot`),
  postexArtifacts: (id: string, finding?: number) =>
    get<{ items: PostexArtifact[] }>(`/tasks/${id}/postex/artifacts${finding ? `?finding=${finding}` : ""}`),
  // 工件正文（命令回显等）：列表只回哈希，正文按需单取。
  postexArtifactBody: (id: string, artifactID: number) =>
    get<{
      id: number;
      kind: string;
      command_sha256: string;
      output_sha256: string;
      body: string;
      truncated: boolean;
      body_file: string;
    }>(`/tasks/${id}/postex/artifacts/${artifactID}/body`),
  // 入口画像：记录代理实测到的端点面，攻击链链首的数据源。
  postexEntries: (id: string) => get<{ items: PostexEntry[]; note: string }>(`/tasks/${id}/postex/entries`),
  // 从入口发起测试：只写 hint 唤醒 planner，不直接向目标发请求。
  postexHintFromEntry: (
    id: string,
    body: { method: string; template: string; params: string[]; phases: string[]; asset_id?: number },
  ) => post<{ id: number; created: boolean; text: string }>(`/tasks/${id}/postex/entries/hint`, body),
  cleanAllFootholds: (id: string) =>
    post<{ cleaned: number; note?: string }>(`/tasks/${id}/postex/footholds/clean-all`, {}),
  // 三图前向可达性（凭据边严格单向）；artifact_only=1 只走有工件支撑的边。
  postexReachable: (id: string, kind: string, nodeID: number, artifactOnly = false) =>
    get<{ items: { id: number; kind: string; rel: string; artifact_id: number; note: string }[] }>(
      `/tasks/${id}/postex/reachable?kind=${encodeURIComponent(kind)}&id=${nodeID}${artifactOnly ? "&artifact_only=1" : ""}`,
    ),
  // 攻击链从 fact 派生节点时取实测正文（detail 是目标原文，只展示不执行）。
  postexFactDetail: (id: string, factID: number) =>
    get<{
      id: number;
      phase: string | null;
      confidence: string | null;
      outcome: string | null;
      summary: string | null;
      detail: string | null;
    }>(`/tasks/${id}/postex/fact/${factID}`),
  // Webshell 登记簿：手工录入 + agent 自动登记双通道；只改平台账本，不在目标机发包/删文件。
  postexWebshells: (id: string) => get<{ items: PostexWebshell[] }>(`/tasks/${id}/postex/webshells`),
  postexWebshellCreate: (
    id: string,
    body: { url: string; path?: string; shell_type?: string; password_ref?: string; state?: string; note?: string },
  ) => post<{ id: number; url: string; state: string }>(`/tasks/${id}/postex/webshells`, body),
  postexWebshellState: (id: string, wid: number, state: string) =>
    patch<{ id: number; state: string }>(`/tasks/${id}/postex/webshells/${wid}/state`, { state }),
  postexWebshellUpdate: (
    id: string,
    wid: number,
    body: { url: string; path?: string; shell_type?: string; password_ref?: string; note?: string },
  ) => put<{ id: number; updated: boolean }>(`/tasks/${id}/postex/webshells/${wid}`, body),
  postexWebshellDelete: (id: string, wid: number) =>
    del<{ id: number; deleted: boolean }>(`/tasks/${id}/postex/webshells/${wid}`),
  // C2 控制：listener/beacon/task/result + implant 构建命令。
  c2Listeners: () => get<{ items: C2Listener[] }>("/c2/listeners"),
  c2CreateListener: (body: { task_id?: number; name: string; bind_addr: string; profile?: string }) =>
    post<{ id: number; name: string; bind_addr: string; master_key: string; pair_code: string; note: string }>(
      "/c2/listeners",
      body,
    ),
  // 删除监听器（级联删除其会话/任务/结果，并清主密钥）
  c2DeleteListener: (id: number) =>
    del<{ id: number; deleted: boolean; beacons_deleted: number; note: string }>(`/c2/listeners/${id}`),
  c2Beacons: (taskID?: number) => get<{ items: C2Beacon[] }>(`/c2/beacons${taskID ? `?task_id=${taskID}` : ""}`),
  c2Tasks: (beaconID?: string) =>
    get<{ items: C2Task[] }>(`/c2/tasks${beaconID ? `?beacon_id=${encodeURIComponent(beaconID)}` : ""}`),
  c2EnqueueTask: (body: { beacon_id: string; cmd: string; shell?: string; timeout?: number }) =>
    post<{ id: number; state: string; beacon_id: string }>("/c2/tasks", body),
  c2Results: (beaconID?: string) =>
    get<{ items: C2Result[] }>(`/c2/results${beaconID ? `?beacon_id=${encodeURIComponent(beaconID)}` : ""}`),
  c2KillBeacon: (id: string) =>
    post<{ beacon_id: string; state: string }>(`/c2/beacons/${encodeURIComponent(id)}/kill`, {}),
  // 会话审批：注册即 pending，人工批准才上线；拒绝是终态（token 会被换掉）。
  c2ApproveBeacon: (id: string) =>
    post<{ beacon_id: string; state: string }>(`/c2/beacons/${encodeURIComponent(id)}/approve`, {}),
  c2RejectBeacon: (id: string, reason?: string) =>
    post<{ beacon_id: string; state: string }>(`/c2/beacons/${encodeURIComponent(id)}/reject`, {
      reason: reason ?? "",
    }),
  // 回显正文（列表只回哈希）
  c2ResultBody: (id: number) => get<C2ResultBody>(`/c2/results/${id}/body`),
  // 载荷目录与渲染（固定模板 + 校验过的 ip/port，不接受自由片段）
  c2Payloads: () => get<PayloadCatalogue>("/c2/payloads"),
  c2RenderPayload: (body: { shell: string; ip: string; port: number; encoding?: string; platform?: string }) =>
    post<RenderedPayload>("/c2/payloads/render", body),
  // C2 命令执行审计链（append-only 哈希链）。
  c2CommandLog: (beaconID?: string, limit = 200) =>
    get<{ items: C2CommandLogEvent[] }>(
      `/c2/command-log?limit=${limit}${beaconID ? `&beacon_id=${encodeURIComponent(beaconID)}` : ""}`,
    ),
  c2VerifyCommandLog: (beaconID?: string) =>
    get<{ broken_at: number; bad_signature_at: number; signed: boolean; ok: boolean }>(
      `/c2/command-log/verify${beaconID ? `?beacon_id=${encodeURIComponent(beaconID)}` : ""}`,
    ),
  c2CommandLogByHash: (cmd: string, beaconID?: string, limit = 200) =>
    get<{ command_sha256: string; count: number; items: C2CommandLogEvent[] }>(
      `/c2/command-log/by-hash?cmd=${encodeURIComponent(cmd)}&limit=${limit}${beaconID ? `&beacon_id=${encodeURIComponent(beaconID)}` : ""}`,
    ),
  // 目标注册（资产树跨任务复用按目标绑定）。
  targets: () => get<{ items: TargetInfo[] }>("/targets"),
  createTarget: (body: { key: string; display_name?: string; kind?: string }) => post<TargetInfo>("/targets", body),
  c2ImplantBuild: (params: { endpoint: string; master_key: string; pair_code: string; listener: number }) =>
    get<{ ldflags: string; targets: { goos: string; goarch: string; cmd: string }[] }>(
      `/c2/implant-build?endpoint=${encodeURIComponent(params.endpoint)}&master_key=${encodeURIComponent(params.master_key)}&pair_code=${encodeURIComponent(params.pair_code)}&listener=${params.listener}`,
    ),
  // 全局 llm_usage 聚合（仪表盘精确计量 token 视图）：按 profile 总量 + 按天分桶。
  usageStats: (days = 365) => get<UsageStats>(`/tokens/usage?days=${days}`),
  // noa 上下文压缩：按 session 展开的次数 / 回收 token / 归档体积。
  noaCompactionStats: (days = 30) => get<NoaCompactionStats>(`/tokens/noa-compaction?days=${days}`),
  // 手动跑一轮 noa 归档清理（自动清理每 6 小时一轮）。只删「宿主已不存在且过期」的。
  noaArchiveSweep: () => post<NoaGCSummary>("/tokens/noa-compaction/sweep"),
  // 手动跑一轮存储保留窗口清理（自动清理每 6 小时一轮）。三项窗口全关时后端返回 400。
  storageSweep: () => post<StorageGCSummary>("/storage/gc/sweep"),
  // ---- 目标管理（总览）----
  // 本任务全部目标（text/vulnclass/state）。
  taskGoals: (id: string) =>
    get<{ goals: TaskGoal[] | null }>(`/tasks/${id}/goals`).then((response) => ({ goals: arr(response.goals) })),
  // 人工新增目标：写入图谱并通知 planner、复活任务。
  addGoal: (id: string, text: string, vulnclass?: string) =>
    post<TaskGoal>(`/tasks/${id}/goals`, { text, vulnclass: vulnclass ?? "" }),
  // 人工修改目标文本（及 vulnclass）：通知 planner「由 old 变为 new」、复活任务。
  updateGoal: (id: string, goalId: string, text: string, vulnclass?: string) =>
    patch<TaskGoal>(`/tasks/${id}/goals/${goalId}`, { text, vulnclass: vulnclass ?? "" }),
  // 人工删除目标（硬删除）：通知 planner，删除不复活任务。
  deleteGoal: (id: string, goalId: string) => del<{ ok: boolean }>(`/tasks/${id}/goals/${goalId}`),

  // ---- 操作约束管理（总览）----
  // 本任务全部操作约束（allow/deny）。
  taskConstraints: (id: string) =>
    get<{ constraints: TaskConstraint[] | null }>(`/tasks/${id}/constraints`).then((response) => ({
      constraints: arr(response.constraints),
    })),
  // 新增约束（不通知 planner，下一轮规划自然读到）。
  addConstraint: (id: string, text: string, kind: TaskConstraint["kind"]) =>
    post<TaskConstraint>(`/tasks/${id}/constraints`, { text, kind }),
  // 修改约束（文本 + allow/deny）。
  updateConstraint: (id: string, constraintId: string, text: string, kind: TaskConstraint["kind"]) =>
    patch<TaskConstraint>(`/tasks/${id}/constraints/${constraintId}`, { text, kind }),
  // 删除约束。
  deleteConstraint: (id: string, constraintId: string) =>
    del<{ ok: boolean }>(`/tasks/${id}/constraints/${constraintId}`),

  // ---- 任务级资产拦截/允许规则（总览）----
  taskInterceptRules: (id: string) =>
    get<{ rules: AssetInterceptRule[] | null }>(`/tasks/${id}/intercept-rules`).then((r) => arr(r.rules)),
  createTaskInterceptRule: (id: string, rule: AssetInterceptRuleInput) =>
    post<AssetInterceptRule>(`/tasks/${id}/intercept-rules`, rule),
  updateTaskInterceptRule: (id: string, ruleId: number, rule: AssetInterceptRuleInput) =>
    put<AssetInterceptRule>(`/tasks/${id}/intercept-rules/${ruleId}`, rule),
  deleteTaskInterceptRule: (id: string, ruleId: number) =>
    del<{ deleted: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}`),
  toggleTaskInterceptRule: (id: string, ruleId: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}/toggle`, { enabled }),

  // P17-2：任务级 worker 数热更新。0=清除覆盖、跟随全局设置。
  setTaskWorkers: (id: string, workerCount: number) =>
    put<{ task_id: string; worker_count: number; effective: number; applied: number; warning: string }>(
      `/tasks/${id}/workers`,
      { worker_count: workerCount },
    ),

  // 本任务测试范围列表（含继承自来源任务的范围）。
  taskScope: (id: string) => get<{ scope: TaskScopeRow[] }>(`/tasks/${id}/scope`),
  // 手动新增一条测试范围（kind=company/root_domain/subdomain/ip/cidr）。
  addTaskScope: (id: string, kind: string, value: string, reason?: string) =>
    post<TaskScopeRow>(`/tasks/${id}/scope`, { kind, value, reason }),
  // 删除本任务的一条测试范围。
  deleteTaskScope: (id: string, scopeId: number) => del<{ ok: boolean }>(`/tasks/${id}/scope/${scopeId}`),

  // ---- workspace file manager (workDir) ----
  workspaceList: (path = "") => get<WorkspaceListing>(`/workspace/list?path=${encodeURIComponent(path)}`),
  workspaceRead: (path: string) => get<WorkspaceFile>(`/workspace/read?path=${encodeURIComponent(path)}`),
  workspaceWrite: (path: string, content: string) =>
    post<{ ok: boolean; path: string }>(`/workspace/write`, { path, content }),
  workspaceMkdir: (path: string) => post<{ ok: boolean; path: string }>(`/workspace/mkdir`, { path }),
  workspaceDelete: (path: string) => del<{ ok: boolean }>(`/workspace/delete?path=${encodeURIComponent(path)}`),
  workspaceUpload: async (dir: string, files: File[]) => {
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await fetch(`/api/workspace/upload?path=${encodeURIComponent(dir)}`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`上传失败: ${r.status}`);
    return r.json() as Promise<{ uploaded: number }>;
  },
  workspaceDownload: async (path: string) => {
    const token = getToken();
    const r = await fetch(`/api/workspace/download?path=${encodeURIComponent(path)}`, {
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    });
    if (!r.ok) throw new Error(`下载失败: ${r.status}`);
    const blob = await r.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = path.split("/").pop() || "download";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  },

  // ---- assets ----
  // Server-side paginated: pass limit/offset, get back the page + full match total.
  assets: (type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(`/assets?type=${type}&limit=${limit}&offset=${offset}`).then(
      (r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 }),
    ),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?dsl=${encodeURIComponent(dsl)}${type ? `&type=${encodeURIComponent(type)}` : ""}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  assetCounts: (taskId = "") =>
    get<Record<string, number>>(`/assets/counts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`),
  deleteAssets: (ids: number[]) =>
    http<{ deleted: number }>("/assets", { method: "DELETE", body: JSON.stringify({ ids }) }),
  // task-scoped view of the same endpoint — server-side paginated like `assets`
  taskAssets: (taskId: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  // DSL search scoped to a task — the backend forces the task_id filter, so it
  // always stays within that task's assets (same DSL grammar as `searchAssets`).
  searchTaskAssets: (taskId: string, dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&dsl=${encodeURIComponent(dsl)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  attachTaskAssets: (taskId: string, assetIds: number[], sourceSummary: string) =>
    post<TaskAssetMutation>(`/tasks/${taskId}/assets`, {
      asset_ids: assetIds,
      source_summary: sourceSummary,
    }),
  registerTaskAssetScopes: (taskId: string, scope: CompanyScopeRule[]) =>
    post<TaskAssetScopeMutation>(`/tasks/${taskId}/assets`, { scope }),
  detachTaskAsset: (taskId: string, assetId: number) => del<{ detached: number }>(`/tasks/${taskId}/assets/${assetId}`),
  taskIntentAssets: (taskId: string) =>
    get<{ assets: IntentAsset[] }>(`/tasks/${taskId}/intent-assets`).then((r) => arr(r.assets)),

  // ---- companies (企业 + 资产范围；归属唯一来源) ----
  companies: () => get<Company[]>("/companies").then(arr),
  createCompany: (name: string, scope: CompanyScopeRule[]) =>
    post<{ id: number; created: boolean; scope_added?: number; scope_invalid?: number; scope_errors?: string[] }>(
      "/companies",
      {
        name,
        scope,
      },
    ),
  addCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
    }),
  updateCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
      reset: true,
    }),
  deleteCompany: (id: number, deleteAssets = false) =>
    http<{ deleted: number; assets_deleted: number }>(`/companies/${id}`, {
      method: "DELETE",
      body: JSON.stringify({ delete_assets: deleteAssets }),
    }),
  // 批量删除企业:一条事务里删掉全部勾选项(可选连带删名下资产),最后统一重算归属。
  deleteCompanies: (ids: number[], deleteAssets = false) =>
    http<{ deleted: number; assets_deleted: number; requested: number }>("/companies", {
      method: "DELETE",
      body: JSON.stringify({ ids, delete_assets: deleteAssets }),
    }),

  // ---- exploration (per task) ----
  frontier: (task?: string) => get<TaskNode[]>(`/exploration/frontier${tq(task)}`).then(arr),
  findings: (task?: string) => get<Finding[]>(`/exploration/findings${tq(task)}`).then(arr),
  findingsPage: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingsPage>(`/exploration/findings?${p.toString()}`);
  },
  findingGroups: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingGroupsPage>(`/exploration/findings/groups?${p.toString()}`);
  },
  // findingAssetTree 取「按资产」视图的左侧树:只含有发现的资产及其祖先,
  // 节点带子树聚合计数。不分页——树是导航结构,一次取完。
  findingAssetTree: (q: Omit<FindingQuery, "page" | "pageSize">) =>
    get<FindingAssetTree>(`/exploration/findings/asset-tree?${findingFilterParams(q).toString()}`),
  findingStats: () => get<FindingStats>("/exploration/findings/stats"),
  // exportFindings 触发发现页导出并下载文件。scope=selected 时传 ids(finding_id 列表);
  // scope=filtered 时传当前筛选(沿用 FindingQuery 的筛选字段);scope=all 忽略筛选。
  // exportFindingsBlob 与 exportFindings 同源，但返回 blob 供页面内预览（不触发下载）。
  exportFindingsBlob: async (opts: {
    format: "md-single" | "md-zip" | "csv" | "json" | "docx" | "sarif";
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
    lang?: "zh-CN" | "zh-TW" | "en-US";
  }): Promise<Blob> => {
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    if (opts.lang) p.set("lang", opts.lang);
    if (opts.scope === "selected") {
      p.set("ids", (opts.ids ?? []).join(","));
    } else if (opts.scope === "filtered" && opts.filters) {
      for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    }
    const token = getToken();
    const r = await fetch(`/api/exploration/findings/export?${p.toString()}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`export: ${r.status}`);
    return r.blob();
  },
  exportFindings: async (opts: {
    format: "md-single" | "md-zip" | "csv" | "json" | "docx" | "sarif";
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
    lang?: "zh-CN" | "zh-TW" | "en-US";
  }) => {
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    if (opts.lang) p.set("lang", opts.lang);
    if (opts.scope === "selected") {
      p.set("ids", (opts.ids ?? []).join(","));
    } else if (opts.scope === "filtered" && opts.filters) {
      for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    }
    const token = getToken();
    const r = await fetch(`/api/exploration/findings/export?${p.toString()}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`export: ${r.status}`);
    const blob = await r.blob();
    // 文件名优先取后端 Content-Disposition,取不到则用默认名。
    const disp = r.headers.get("Content-Disposition") ?? "";
    const m = disp.match(/filename="?([^"]+)"?/);
    const filename = m?.[1] ?? `findings-export`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  getFinding: (id: string, contextTaskId?: string) =>
    get<Finding>(
      `/exploration/findings/${id}${contextTaskId ? `?context_task=${encodeURIComponent(contextTaskId)}` : ""}`,
    ),
  // 任务报告 Tab：一次取回该任务全部 finding 的完整报告（含 report 正文），避免 N+1。
  findingReportBundle: (task: string) =>
    get<{ items: Finding[]; total: number }>(`/exploration/findings/report-bundle?task=${encodeURIComponent(task)}`),
  findingTraffic: (id: string, contextTask?: string) =>
    get<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  bindFindingTraffic: (id: string, traffic_refs: TrafficEvidenceRef[], contextTask?: string) =>
    post<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { traffic_refs },
    ),
  // 代码层自动关联：按 evidence 引用的 traffic id + 意图关联号，零 token、不调模型。
  autoBindFindingTraffic: (id: string, contextTask?: string) =>
    post<FindingTraffic>(
      `/exploration/findings/${id}/traffic/auto-bind${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      {},
    ),
  editFindingTraffic: (
    id: string,
    bindingId: string,
    version: number,
    fields: { role: TrafficEvidenceRole; note: string },
    contextTask?: string,
  ) =>
    patch<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version, ...fields },
    ),
  removeFindingTraffic: (id: string, bindingId: string, version: number, contextTask?: string) =>
    del<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version },
    ),
  orderFindingTraffic: (id: string, binding_ids: string[], version: number, contextTask?: string) =>
    http<FindingTraffic>(
      `/exploration/findings/${id}/traffic/order${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { method: "PUT", body: JSON.stringify({ binding_ids, version }) },
    ),
  findingTrafficDetail: (id: string, bindingId: string, contextTask?: string) =>
    get<FindingTrafficDetail>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingTrafficBody: (
    id: string,
    bindingId: string,
    side: "request" | "response",
    offset: number,
    contextTask?: string,
  ) =>
    get<EvidenceBodyPreview>(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&offset=${offset}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  downloadFindingTrafficBody: async (
    id: string,
    bindingId: string,
    side: "request" | "response",
    contextTask?: string,
  ) => {
    const token = getToken();
    const response = await fetch(
      `/api/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&download=1${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} },
    );
    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: "下载失败" }));
      throw new Error(error.error ?? "下载失败");
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `evidence-${bindingId}-${side}.bin`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  // saveFindingTrafficShot 把前端真实 UI 渲染的报文 pane 截图存档，供报告导出
  // 嵌入。png 为 Uint8Array，后端按 PNG 头校验尺寸。
  // trafficShotUrl 给 <img src> 用：同源请求自动带 rapier_token cookie，
  // 供「关联流量」面板把绑定级截图直接显示在对应报文下面。
  trafficShotUrl: (id: string, bindingId: string, contextTask?: string) => {
    const query = new URLSearchParams();
    if (contextTask) query.set("context_task", contextTask);
    const qs = query.toString();
    return `/api/exploration/findings/${id}/traffic/${bindingId}/shot${qs ? `?${qs}` : ""}`;
  },
  saveFindingTrafficShot: async (id: string, bindingId: string, png: Blob, contextTask?: string) => {
    const token = getToken();
    const response = await fetch(
      `/api/exploration/findings/${id}/traffic/${bindingId}/shot${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      {
        method: "PUT",
        headers: token
          ? { Authorization: `Bearer ${token}`, "Content-Type": "image/png" }
          : { "Content-Type": "image/png" },
        body: png,
      },
    );
    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: "截图存档失败" }));
      throw new Error(error.error ?? "截图存档失败");
    }
    return response.json();
  },
  // deleteFindingTrafficShot 删掉人工截图，之后可重新粘贴/上传/跳包重截，或留空。
  deleteFindingTrafficShot: (id: string, bindingId: string, contextTask?: string) =>
    del<{ binding_id: number; deleted: boolean }>(
      `/exploration/findings/${id}/traffic/${bindingId}/shot${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  // 复现步骤与步骤截图位：截图按 step_index 存，跳包/上传/粘贴都落到同一格。
  findingReproduction: (id: string, contextTask?: string) =>
    get<{ steps: ReproductionStep[] | null }>(
      `/exploration/findings/${id}/reproduction${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingReproductionShots: (id: string, contextTask?: string) =>
    get<{ shots: ReproductionShotMeta[] | null }>(
      `/exploration/findings/${id}/reproduction/shots${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  // reproductionShotUrl 给 <img src> 用：同源请求会自动带上 rapier_token cookie。
  reproductionShotUrl: (id: string, step: number, contextTask?: string) => {
    const query = new URLSearchParams();
    if (contextTask) query.set("context_task", contextTask);
    const qs = query.toString();
    return `/api/exploration/findings/${id}/reproduction/${step}/shot${qs ? `?${qs}` : ""}`;
  },
  saveFindingReproductionShot: async (id: string, step: number, png: Blob, contextTask?: string) => {
    const token = getToken();
    const response = await fetch(
      `/api/exploration/findings/${id}/reproduction/${step}/shot${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      {
        method: "PUT",
        headers: token
          ? { Authorization: `Bearer ${token}`, "Content-Type": "image/png" }
          : { "Content-Type": "image/png" },
        body: png,
      },
    );
    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: "截图保存失败" }));
      throw new Error(error.error ?? "截图保存失败");
    }
    return response.json();
  },
  deleteFindingReproductionShot: (id: string, step: number, contextTask?: string) =>
    del<{ step_index: number; deleted: boolean }>(
      `/exploration/findings/${id}/reproduction/${step}/shot${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  // 漏洞链路:该漏洞节点回溯到任务初始节点的子图(节点 + 关系)。
  findingLineage: (id: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/findings/${id}/lineage`),
  setFindingStatus: (id: string, status: FindingStatus) => patch<Finding>(`/exploration/findings/${id}`, { status }),
  setFindingSeverity: (id: string, severity: Severity) => patch<Finding>(`/exploration/findings/${id}`, { severity }),
  // 一次保存漏洞的名称/类别/严重等级(发现列表行内编辑用),只传出现的字段。
  updateFinding: (
    id: string,
    fields: { name?: string; vulnclass?: string; severity?: Severity; status?: FindingStatus },
  ) => patch<Finding>(`/exploration/findings/${id}`, fields),
  // 删除漏洞:移除 findings 记录 + 来源探索节点(从发现列表/任务发现 Tab/探索图一并消失)。
  deleteFinding: (id: string) => del<{ deleted: boolean; id: number }>(`/exploration/findings/${id}`),
  // 批量删除漏洞:一条事务里删掉全部勾选项(行 + 来源探索节点),任一失败整批回滚。
  // ids 走查询串,与导出接口共用同一套编码。
  deleteFindings: (ids: string[]) =>
    del<{ deleted: number; requested: number }>(
      `/exploration/findings?ids=${ids.map((id) => encodeURIComponent(id)).join(",")}`,
    ),
  findingRetests: (id: string) =>
    get<{ retests: FindingRetest[] }>(`/exploration/findings/${encodeURIComponent(id)}/retests`).then((r) =>
      arr(r.retests),
    ),
  activeFindingRetests: () =>
    get<{ retests: ActiveFindingRetest[] }>("/exploration/findings/retests/active").then((r) => arr(r.retests)),
  startFindingRetest: (id: string, notes: string) =>
    post<{ retest: FindingRetest; created: boolean }>(`/exploration/findings/${encodeURIComponent(id)}/retests`, {
      notes,
    }),
  deepenFinding: (id: string, description: string) =>
    post<FindingDeepenResponse>(`/exploration/findings/${id}/deepen`, { description }),
  // findingReportRegens 返回仍在跑的「重生成报告」会话（finding_id → conversation_id）
  // 以及批量队列的进度快照。前端据此清掉已结束的「生成中」标记——会话可能几秒内
  // 就因额度不足失败——同时不需要再单独轮询一个队列接口。
  findingReportRegens: () =>
    get<{ regens: Record<string, number> | null; batch?: ReportRegenBatchStatus | null }>(
      "/exploration/findings/report-regens",
    ).then((r) => ({ regens: r.regens ?? {}, batch: r.batch ?? null })),
  // regenerateFindingReport 让 reporter 在独立会话里按当前证据重写报告，返回会话 id。
  // already_running=true 表示该漏洞已有一次重生成在跑，返回的是那个会话（幂等）。
  regenerateFindingReport: (id: string) =>
    post<{
      conversation_id: number;
      finding_id: number;
      task_id: number;
      finding_node_id: number;
      already_running?: boolean;
    }>(`/exploration/findings/${encodeURIComponent(id)}/report/regenerate`),
  // regenerateFindingReportsBatch 按当前筛选把「报告有缺口且能重生成」的漏洞排队补报告。
  // dry_run=true 只回候选数，用于确认框给出真实数字（避免点确认后才发现 0 条）。
  regenerateFindingReportsBatch: (params: ReportRegenBatchRequest) =>
    post<ReportRegenBatchResult>("/exploration/findings/report/regenerate-batch", params),
  // fillFindingTemplateReports 用结构化字段补报告，不调模型、不受额度影响。
  // 默认只填空报告；dry_run 只回候选数，供确认框展示真实条数。
  fillFindingTemplateReports: (params: TemplateFillRequest) =>
    post<TemplateFillResult>("/exploration/findings/report/template-fill", params),
  intents: (task?: string) => get<TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  tokenStats: (task?: string) =>
    get<{ workers: TokenUsage[]; sessions: SessionTokenUsage[]; total: TokenTotal }>(
      `/exploration/tokens${tq(task)}`,
    ).then((r) => ({
      workers: arr(r.workers),
      sessions: arr(r.sessions),
      total: r.total,
    })),
  explorationGraph: (task?: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/graph${tq(task)}`),
  // 播报板:服务端按创建顺序分页的探索节点(默认最新在前)。
  explorationNodes: (task: string, query: ExplorationNodeQuery = {}) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    q.set("page", String(query.page ?? 1));
    q.set("size", String(query.size ?? 20));
    if (query.kinds?.length) q.set("kind", query.kinds.join(","));
    if (query.states?.length) q.set("state", query.states.join(","));
    if (query.q?.trim()) q.set("q", query.q.trim());
    if (query.order === "asc") q.set("order", "asc");
    return get<ExplorationNodePage>(`/exploration/nodes?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? 0,
      page: r.page ?? 1,
      size: r.size ?? query.size ?? 20,
      edges: arr(r.edges),
      refs: r.refs ?? {},
      assets: r.assets ?? {},
    }));
  },
  activity: (task?: string, opts?: { intent?: string; since?: number; limit?: number }) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (opts?.intent) q.set("intent", opts.intent);
    if (opts?.since) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: Activity[]; cursor: number }>(`/exploration/activity?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
    }));
  },
  activityDetail: (id: number, task?: string) => get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),
  // Reverse-paginated session history. session = "main" | "plan" | "intent:<id>".
  // before=0 → latest page; before=<id> → the older page ending before that id.
  // snapshotCursor is the TASK-level max id at query time — open the task SSE at
  // since=snapshotCursor so history (id≤cursor) and the live tail (id>cursor) meet
  // gap-free. hasMore = still-older steps exist (drives scroll-up loading).
  activityHistory: (task: string, session: string, before = 0, limit = 200) => {
    const q = new URLSearchParams({ session, limit: String(limit) });
    if (task) q.set("task", task);
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; snapshot_cursor: number; earliest_cursor: number; has_more: boolean }>(
      `/exploration/activity/history?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      snapshotCursor: r.snapshot_cursor ?? 0,
      earliestCursor: r.earliest_cursor ?? 0,
      hasMore: !!r.has_more,
    }));
  },
  // Paged worker (intent) session list — reaches past the legacy fixed 300 cap.
  // before=0 → newest page; before=<id> → older page. has_more = older intents exist.
  intentsPage: (task: string, before = 0, limit = 300) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (task) q.set("task", task);
    q.set("before", String(Math.max(before, 0)));
    q.set("page", "1"); // marker so the backend returns the paged {items,has_more} shape
    return get<{ items: TaskNode[]; has_more: boolean }>(`/exploration/intents?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      hasMore: !!r.has_more,
    }));
  },

  // Main-agent conversation segments of a task. Each segment is a resettable session
  // (clean transcript/context) over the same task; `current` is the writable one.
  mainSessions: (task: string) =>
    get<{ sessions: { seq: number; created_at: string }[]; current: number }>(
      `/exploration/main-sessions${tq(task)}`,
    ).then((r) => ({ sessions: arr(r.sessions), current: r.current ?? 0 })),
  // Start a fresh main-agent session segment (does not touch the task's graph/assets/goal).
  newMainSession: (task: string) =>
    post<{ seq: number; created_at: string; current: number }>(`/exploration/main-session/new${tq(task)}`),

  // ---- traffic / audit / report / chat ----
  audit: (task?: string) => get<Audit>(`/audit${tq(task)}`),
  // 审计关联链三件套（只读）：哈希链事件、链完整性校验、孤儿请求对账。
  auditChain: (task: string, limit = 200) =>
    get<AuditChainResult>(`/audit/chain?task=${encodeURIComponent(task)}&limit=${limit}`),
  auditVerify: (task: string) => get<AuditVerifyResult>(`/audit/verify?task=${encodeURIComponent(task)}`),
  auditOrphans: (task: string, window = 300) =>
    get<AuditOrphanReport>(`/audit/orphans?task=${encodeURIComponent(task)}&window=${window}`),
  traffic: (
    page = 0,
    size = 100,
    host = "",
    method = "",
    q = "",
    opts: {
      body?: string;
      path?: string;
      status?: string;
      respMin?: string;
      respMax?: string;
      sort?: string;
      order?: string;
    } = {},
  ) =>
    get<TrafficResp>(
      `/traffic?page=${page}&size=${size}` +
        (host ? `&host=${encodeURIComponent(host)}` : "") +
        (method && method !== "all" ? `&method=${encodeURIComponent(method)}` : "") +
        (q ? `&q=${encodeURIComponent(q)}` : "") +
        (opts.body ? `&body=${encodeURIComponent(opts.body)}` : "") +
        (opts.path ? `&path=${encodeURIComponent(opts.path)}` : "") +
        (opts.status && opts.status !== "all" ? `&status=${encodeURIComponent(opts.status)}` : "") +
        (opts.respMin ? `&resp_min=${encodeURIComponent(opts.respMin)}` : "") +
        (opts.respMax ? `&resp_max=${encodeURIComponent(opts.respMax)}` : "") +
        (opts.sort ? `&sort=${encodeURIComponent(opts.sort)}` : "") +
        (opts.order ? `&order=${encodeURIComponent(opts.order)}` : ""),
    ),
  trafficExchange: (id: string) => get<TrafficDetail>(`/traffic/exchange?id=${encodeURIComponent(id)}`),
  trafficHosts: () => get<{ hosts: TrafficHost[] }>(`/traffic/hosts`),
  trafficDeleteHost: (host: string) => del<{ deleted: number }>(`/traffic?host=${encodeURIComponent(host)}`),
  trafficDeleteHosts: (hosts: string[]) => del<{ deleted: number }>(`/traffic/hosts`, { hosts }),
  // Purges every exchange and compacts the index; `reclaimed` is the bytes of
  // index handed back to the filesystem. Evidence bound to findings is kept.
  trafficDeleteAll: () => del<{ deleted: number; reclaimed: number }>(`/traffic/all`),

  // ---- app settings (runtime toggles) ----
  settings: () => get<Settings>(`/settings`),
  setSettings: (patch: Partial<Settings>) => put<Settings>(`/settings`, patch),

  // ---- 代码审计任务（独立工作台；路径即扫描范围）----
  auditTasks: () => get<{ tasks: AuditTask[] }>("/audit-tasks").then((r) => arr(r.tasks)),
  auditTask: (id: number) => get<AuditTask>(`/audit-tasks/${id}`),
  createAuditTask: (input: {
    name: string;
    description: string;
    source_path: string;
    backend: "builtin" | "semgrep";
    exclude_dirs?: string;
  }) => post<AuditTask>("/audit-tasks", input),
  updateAuditTask: (
    id: number,
    input: {
      name: string;
      description: string;
      source_path: string;
      backend: "builtin" | "semgrep";
      exclude_dirs?: string;
    },
  ) => patch<AuditTask>(`/audit-tasks/${id}`, input),
  deleteAuditTask: (id: number) => del<{ deleted: number }>(`/audit-tasks/${id}`),
  probeAuditPath: (path: string) =>
    post<{ ok: boolean; path?: string; error?: string }>("/audit-tasks/probe-path", { path }),
  // 扫描是平台动作：后台跑、进度可轮询、结果落库，不经模型转述。
  auditTaskDetail: (id: number) =>
    get<{ task: AuditTask; latest_scan: AuditScan | null; stats: AuditCandidateStats }>(`/audit-tasks/${id}/detail`),
  runAuditScan: (id: number) =>
    post<{ scan_id: number; task_id: number; backend: string; accepted: boolean }>(`/audit-tasks/${id}/scan`, {}),
  auditScanProgress: (id: number) =>
    get<{ progress: AuditScanProgress | null; live: boolean }>(`/audit-tasks/${id}/scan-progress`),
  auditScans: (id: number) => get<{ latest: AuditScan | null; scans: AuditScan[] }>(`/audit-tasks/${id}/scans`),
  auditCandidates: (id: number, opts: { severity?: string; status?: string; q?: string; limit?: number } = {}) => {
    const p = new URLSearchParams();
    if (opts.severity) p.set("severity", opts.severity);
    if (opts.status) p.set("status", opts.status);
    if (opts.q) p.set("q", opts.q);
    if (opts.limit) p.set("limit", String(opts.limit));
    const qs = p.toString();
    return get<{ candidates: AuditCandidate[]; stats: AuditCandidateStats }>(
      `/audit-tasks/${id}/candidates${qs ? `?${qs}` : ""}`,
    );
  },
  setAuditCandidateStatus: (taskId: number, cid: number, status: string, note = "") =>
    patch<AuditCandidate>(`/audit-tasks/${taskId}/candidates/${cid}`, { status, note }),
  createAuditCandidate: (taskId: number, input: AuditCandidateInput) =>
    post<AuditCandidate>(`/audit-tasks/${taskId}/candidates`, input),
  updateAuditCandidate: (taskId: number, cid: number, input: AuditCandidateInput) =>
    put<AuditCandidate>(`/audit-tasks/${taskId}/candidates/${cid}`, input),
  deleteAuditCandidate: (taskId: number, cid: number) =>
    del<{ deleted: number }>(`/audit-tasks/${taskId}/candidates/${cid}`),
  // ---- 审计报告（一等对象，完整 CRUD + 生成 + 导出）----
  auditReports: (taskId: number) =>
    get<{ reports: AuditReport[] }>(`/audit-tasks/${taskId}/reports`).then((r) => arr(r.reports)),
  allAuditReports: () => get<{ reports: AuditReportWithTask[] }>("/audit-reports").then((r) => arr(r.reports)),
  auditReport: (rid: number) => get<AuditReport>(`/audit-reports/${rid}`),
  createAuditReport: (taskId: number, input: AuditReportInput) =>
    post<AuditReport>(`/audit-tasks/${taskId}/reports`, input),
  generateAuditReport: (taskId: number, input: AuditReportInput) =>
    post<AuditReport>(`/audit-tasks/${taskId}/reports/generate`, input),
  updateAuditReport: (rid: number, input: AuditReportInput) => patch<AuditReport>(`/audit-reports/${rid}`, input),
  deleteAuditReport: (rid: number) => del<{ deleted: number }>(`/audit-reports/${rid}`),
  downloadAuditReport: async (rid: number, title: string) => {
    const token = getToken();
    const r = await fetch(`/api/audit-reports/${rid}/export`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`导出失败：${r.status}`);
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    const safe = title.replace(/[\\/:*?"<>|]/g, "_").trim() || `audit-report-${rid}`;
    a.download = `${safe}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  // P0-2 全局 Kill Switch：熔断是持久状态，查看/触发/解除各走独立入口。
  // 全局护栏状态：横幅在登录页也会挂载，未登录时该接口返回 401。
  // 必须关掉 401 自动跳转，否则「401 → 跳 /login → 横幅重挂 → 再 401」会无限刷新登录页。
  globalGuard: () => http<GlobalGuardStatus>(`/global-guard`, undefined, { redirectOn401: false }),
  tripGlobalGuard: (reason?: string) => post<GlobalGuardStatus>(`/global-guard/trip`, { reason: reason ?? "" }),
  resetGlobalGuard: () => post<GlobalGuardStatus>(`/global-guard/reset`, {}),
  // Run a real "test" search with the given (or saved) config to verify it works.
  testWebSearch: (patch: {
    web_search_backend?: string;
    web_search_proxy?: string;
    brave_search_api_key?: string;
    tavily_search_api_key?: string;
  }) => post<{ ok: boolean; error?: string; count?: number; backend?: string }>(`/settings/web-search/test`, patch),

  // ---- 模型定价表（按金额早停用）：一行一个模型，按 pattern 小写子串匹配 ----
  modelPrices: () => get<{ prices: ModelPrice[]; budget_usd: number }>(`/settings/model-prices`),
  saveModelPrice: (p: Omit<ModelPrice, "id"> & { id?: number }) => put<{ id: number }>(`/settings/model-prices`, p),
  deleteModelPrice: (id: number) => del<{ ok: boolean }>(`/settings/model-prices/${id}`),

  // ---- 漏洞 IM 推送 ----
  // 渠道是多实例资源（同一类型可配多个机器人、各有过滤规则），因此独立成组，
  // 不塞进扁平的 settings 键值里。
  notifyMeta: () => get<NotificationMeta>(`/notify/meta`),
  notifyChannels: () => get<{ channels: NotificationChannel[] }>(`/notify/channels`).then((r) => arr(r.channels)),
  notifyCreateChannel: (payload: {
    name: string;
    kind: string;
    enabled?: boolean;
    mode?: string;
    config: Record<string, unknown>;
    filter?: NotificationFilter;
    rate_per_min?: number;
  }) => post<{ id: number }>(`/notify/channels`, payload),
  // PATCH 语义：只提交要改的字段。config 里的掩码值原样回传即表示「保持原值」。
  notifyUpdateChannel: (
    id: number,
    payload: {
      name?: string;
      kind?: string;
      enabled?: boolean;
      mode?: string;
      config?: Record<string, unknown>;
      filter?: NotificationFilter;
      rate_per_min?: number;
    },
  ) => patch<{ id: number }>(`/notify/channels/${id}`, payload),
  notifyDeleteChannel: (id: number) => del<{ ok: boolean }>(`/notify/channels/${id}`),
  // 同步发一条测试消息；失败时后端会把渠道的原始错误回传，供排查配置。
  notifyTestChannel: (id: number) => post<{ ok: boolean; latency_ms: number }>(`/notify/channels/${id}/test`),
  notifyDeliveries: (q: { channelId?: number; state?: string; page?: number; pageSize?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.channelId) p.set("channel_id", String(q.channelId));
    if (q.state) p.set("state", q.state);
    p.set("page", String(q.page ?? 1));
    p.set("page_size", String(q.pageSize ?? 50));
    return get<{ deliveries: NotificationDelivery[]; total: number; page: number; page_size: number }>(
      `/notify/deliveries?${p.toString()}`,
    ).then((r) => ({ ...r, deliveries: arr(r.deliveries) }));
  },
  notifyRetryDelivery: (id: number) => post<{ ok: boolean }>(`/notify/deliveries/${id}/retry`),
  report: async (task?: string) => {
    const token = getToken();
    const r = await fetch(`/api/report${tq(task)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(`report: ${r.status}`);
    return r.text();
  },
  chatMentions: (kind: string, query: string, signal?: AbortSignal, cursor = "") =>
    http<{ items: ChatMention[]; next_cursor?: string }>(
      `/chat/mentions?${new URLSearchParams({ kind, q: query, cursor })}`,
      { signal },
    ),
  chat: (message: string, task?: string, attachments?: ChatAttachment[], seg?: number) =>
    post<{ reply: string; mode: string }>(`/chat${tq(task)}`, { message, attachments, seg }),
  chatStatus: (taskId: string) => get<{ running: boolean }>(`/tasks/${taskId}/chat/status`),
  // 方式1 文件上传:落到会话/任务工作目录 uploads/，返回可供 agent Read 的相对路径。
  chatUpload: async (scope: "task" | "session" | "staging", id: string, files: File[]) => {
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await fetch(`/api/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(`上传失败: ${r.status} ${await r.text()}`);
    return r.json() as Promise<{ attachments: ChatAttachment[] }>;
  },
  stopChat: (taskId: string) => post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),

  // ---- LLM ----
  getLLM: () =>
    get<{
      configured: boolean;
      provider: string;
      model: string;
      base_url: string;
      proxy?: string;
      key_set: boolean;
      rate_per_second?: number;
      rate_per_minute?: number;
      context_window_k?: number;
      thinking_type?: string;
      reasoning_effort?: string;
    }>("/llm"),
  setLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    rate_per_second = 0,
    rate_per_minute = 0,
    proxy = "",
    context_window_k = 0,
  ) => post("/llm", { provider, model, base_url, proxy, api_key, rate_per_second, rate_per_minute, context_window_k }),
  testLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    proxy = "",
    thinking_type = "",
    reasoning_effort = "",
    profile_id?: number,
    streaming = true, // 用该配置真实的收发模式来测，别让"流式能通、非流式不通"漏到会话里
    session_header_key = "", // 非空=测试请求也带该自定义会话头（值为一次性 session id）
  ) =>
    // reply = 模型实际回复(已截断);一个字都不回的配置后端直接判失败
    post<{ ok: boolean; error?: string; latency_ms?: number; model?: string; reply?: string }>("/llm/test", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      thinking_type,
      reasoning_effort,
      profile_id,
      streaming,
      session_header_key,
    }),
  // 批量验证已保存的配置：后端按每项实际会用的参数发一次最小 completion，
  // 并发与单条失败都不影响其它项，结果逐项返回。
  testLLMBatch: (profile_ids: number[], concurrency = 2) =>
    post<LLMVerifyBatchResult>("/llm/test/batch", { profile_ids, concurrency }),
  llmProfiles: () => get<{ profiles: LLMProfile[] }>("/llm/profiles").then((r) => arr(r.profiles)),
  saveLLMProfile: (p: {
    id?: number; // omit/0 = create; set = update that profile
    name: string;
    format: string;
    model: string;
    base_url?: string;
    proxy?: string;
    api_key?: string; // blank on update keeps the existing key
    rate_per_second?: number;
    rate_per_minute?: number;
    context_window_k?: number;
    thinking_type?: string; // ""(不发送)|"disabled"|"enabled"
    reasoning_effort?: string; // ""(不发送)|"low"|"medium"|"high"|"xhigh"|"max"
    priority?: number; // 轮询顺位，越大越先用
    pool_exclude?: boolean; // true=不作为故障转移目标
    streaming?: boolean; // true(默认)=流式 | false=非流式
    max_tokens?: number; // 单次回复输出上限；0=不发送，由服务端默认值决定
    max_tokens_field?: string; // ""=max_tokens(默认) | "max_completion_tokens"（仅 openai 格式）
    session_header_key?: string; // 非空=每次请求带该 HTTP 头，头值=当前会话 session id；""=不发送
    retry?: LLMRetryOverride; // 本配置的重试覆盖；各项留 0 = 跟随全局重试策略
  }) => post<{ id: number }>("/llm/profiles", p),
  deleteLLMProfile: (id: string) => del<{ deleted: number }>(`/llm/profiles/${id}`),
  activateLLMProfile: (id: string) => post<{ ok: boolean }>("/llm/profiles/active", { id: Number(id) }),
  // 取消激活：带 id 只取消该配置（多激活），不带 id = 清空全部激活。配置行保留。
  deactivateLLMProfile: (id?: string) =>
    del<{ ok: boolean }>("/llm/profiles/active", id ? { id: Number(id) } : undefined),
  // 轮询链的实际顺序 + 各配置的熔断状态。
  llmPool: () => get<LLMPoolStatus>("/llm/pool"),
  // 清除熔断，让下一次调用立刻重试该配置；不传 id = 全部清除。
  resetLLMPool: (id?: string) => post<LLMPoolStatus>("/llm/pool/reset", { id: id ? Number(id) : 0 }),
  // 全局重试策略（五层各自的次数+间隔）。全 0 = 全部走内置默认。
  llmRetryPolicy: () => get<LLMRetryPolicy>("/llm/retry-policy"),
  saveLLMRetryPolicy: (p: LLMRetryPolicy) => post<LLMRetryPolicy>("/llm/retry-policy", p),
  fetchLLMModels: (provider: string, base_url: string, api_key: string, proxy = "", profile_id?: number) =>
    post<{ ok: boolean; error?: string; models?: string[] }>("/llm/models", {
      provider,
      base_url,
      api_key,
      proxy,
      profile_id,
    }),

  // ---- agents ----
  agents: () => get<{ agents: Agent[] }>("/agents").then((r) => arr(r.agents)),
  getAgent: (key: string) => get<AgentDetail>(`/agents/${key}`),
  createAgent: (key: string, name: string, description = "") => post<Agent>("/agents", { key, name, description }),
  updateAgent: (key: string, name: string, description = "") =>
    patch<{ ok: boolean }>(`/agents/${key}`, { name, description }),
  deleteAgent: (key: string) => del<{ deleted: string }>(`/agents/${key}`),

  // ---- conversations (chat page) ----
  conversations: () => get<{ conversations: Conversation[] }>("/conversations").then((r) => arr(r.conversations)),
  createConversation: (agent_key: string, title = "", llm_profile_id?: number | null) =>
    post<Conversation>("/conversations", { agent_key, title, llm_profile_id: llm_profile_id ?? null }),
  updateConversation: (id: number, input: { title?: string; pinned?: boolean }) =>
    patch<Conversation>(`/conversations/${id}`, input),
  renameConversation: (id: number, title: string) => patch<Conversation>(`/conversations/${id}`, { title }),
  pinConversation: (id: number, pinned: boolean) => patch<Conversation>(`/conversations/${id}`, { pinned }),
  updateConversationProfile: (id: number, llm_profile_id: number | null) =>
    patch<{ ok: boolean }>(`/conversations/${id}/profile`, { llm_profile_id }),
  deleteConversation: (id: number) => del<{ deleted: number }>(`/conversations/${id}`),
  deleteConversations: (ids: number[]) =>
    post<{ items: { id: number; ok: boolean; error?: string }[] }>("/conversations/delete/batch", { ids }),
  // Incremental tail: steps after `since` (id ASC) — live poll + post-send fetch.
  conversationMessages: (id: number, since = 0) =>
    get<{ items: Activity[]; cursor: number; running: boolean }>(`/conversations/${id}/messages?since=${since}`).then(
      (r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running }),
    ),
  // Reverse pagination: the latest `limit` steps (before=0) or the page of older
  // steps ending before id `before`. hasMore = still-older steps exist.
  conversationHistory: (id: number, before = 0, limit = 200) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; cursor: number; running: boolean; hasMore: boolean }>(
      `/conversations/${id}/messages?${q.toString()}`,
    ).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running, hasMore: !!r.hasMore }));
  },
  conversationGoal: (id: number) =>
    get<{ goal: import("./types").ConversationGoal | null }>(`/conversations/${id}/goal`).then((r) => r.goal ?? null),
  conversationMsgDetail: (id: number, seq: number) =>
    get<{ detail: string }>(`/conversations/${id}/messages/${seq}`).then((r) => r.detail ?? ""),
  sendConversationMessage: (id: number, message: string, attachments?: ChatAttachment[]) =>
    post<{ status: string }>(`/conversations/${id}/messages`, { message, attachments }),
  stopConversation: (id: number) => post<{ status: string }>(`/conversations/${id}/stop`, {}),
  saveAgentPrompt: (key: string, template: string, note = "") =>
    put<{ version: number }>(`/agents/${key}/prompt`, { template, note }),
  resetAgentPrompt: (key: string) => post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),
  // 收尾提示词(超时/步数耗尽的 settlement 提示);prompt 空串=清除覆盖、用内置默认;
  // max_turns 省略则不动、传 0=用内置默认轮数
  saveAgentWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup`, { prompt, max_turns: maxTurns }),
  resetAgentWrapup: (key: string) =>
    post<{ ok: boolean; wrapup_default: string; wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/reset`, {}),
  // 任务级超时收尾词(仅 worker/planner);prompt 空=清除、用内置默认
  saveAgentTaskTimeoutWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup/task-timeout`, { prompt, max_turns: maxTurns }),
  resetAgentTaskTimeoutWrapup: (key: string) =>
    post<{ ok: boolean; task_timeout_wrapup_default: string; task_timeout_wrapup_max_turns_default: number }>(
      `/agents/${key}/wrapup/task-timeout/reset`,
      {},
    ),
  // P3 triggers (仅自定义 agent)
  agentTriggers: (key: string) =>
    get<{ triggers: AgentTrigger[] }>(`/agents/${key}/triggers`).then((r) => arr(r.triggers)),
  createTrigger: (key: string, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    post<AgentTrigger>(`/agents/${key}/triggers`, t),
  updateTrigger: (id: number, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    patch<{ ok: boolean }>(`/triggers/${id}`, t),
  deleteTrigger: (id: number) => del<{ deleted: number }>(`/triggers/${id}`),
  saveAgentConfig: (
    key: string,
    patch: {
      llm_profile_id?: number | null; // number=绑定；null=解绑(跟随任务/全局)；缺省=不动
      max_turns?: number;
      run_seconds?: number;
      web_search?: boolean;
      interactive_shell?: boolean;
      trigger_run_mode?: "serial" | "parallel";
      trigger_merge_mode?: "by_task" | "all" | "none";
      trigger_max_parallel?: number;
    },
  ) => put<{ ok: boolean }>(`/agents/${key}/config`, patch),
  agentPromptVersions: (key: string) =>
    get<{ versions: PromptVersion[] }>(`/agents/${key}/prompts`).then((r) => arr(r.versions)),
  agentVariables: (key: string) =>
    get<{ variables: PromptVar[] }>(`/agents/${key}/variables`).then((r) => arr(r.variables)),
  previewAgentPrompt: (key: string, template: string, sample?: Record<string, string>) =>
    post<{ rendered: string; error?: string }>(`/agents/${key}/prompt/preview`, { template, sample }),
  getAgentVisibility: (key: string) => get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),
  setAgentVisibility: (key: string, mcp: number[], skill: string[]) =>
    put<{ ok: boolean }>(`/agents/${key}/visibility`, { mcp, skill }),

  // ---- tools (内置工具目录) ----
  tools: () => get<{ tools: Tool[] }>("/tools").then((r) => arr(r.tools)),
  saveTool: (key: string, patch: Pick<Tool, "description" | "schema" | "agents" | "enabled" | "deferred">) =>
    put<{ ok: boolean }>(`/tools/${key}`, patch),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),
  // custom tools (自定义工具)
  createCustomTool: (
    t: Pick<Tool, "key" | "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => post<{ key: string }>("/tools/custom", t),
  updateCustomTool: (
    key: string,
    t: Pick<Tool, "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => put<{ ok: boolean }>(`/tools/custom/${key}`, t),
  deleteCustomTool: (key: string) => del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: { kind: string; exec: Record<string, unknown>; params: Record<string, unknown> }) =>
    post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () => post<{ python_interpreter: string }>("/settings/python/detect", {}),

  // ---- mcp ----
  mcpServers: () => get<{ servers: MCPServer[] }>("/mcp").then((r) => arr(r.servers)),
  saveMcpServer: (m: Partial<MCPServer>) => post<{ id: number }>("/mcp", m),
  deleteMcpServer: (id: number) => del<{ deleted: number }>(`/mcp/${id}`),
  mcpTools: (id: number) => get<{ tools: MCPTool[] }>(`/mcp/${id}/tools`).then((r) => arr(r.tools)),
  refreshMcpServer: (id: number) => post<{ tools: MCPTool[] }>(`/mcp/${id}/refresh`, {}).then((r) => arr(r.tools)),

  // ---- skills (文件系统) ----
  skills: () => get<{ skills: SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  createSkill: (s: {
    name: string;
    description: string;
    license?: string;
    compatibility?: string;
    mcps?: string[];
    instructions?: string;
  }) => post<{ name: string }>("/skills", s),
  // uploadSkill installs a skill from a .zip (multipart). Surfaces the backend
  // error text (e.g. 已存在 / 缺少 SKILL.md) so the UI can show a precise message.
  uploadSkill: async (file: File, overwrite = false): Promise<{ name: string; files: number }> => {
    const fd = new FormData();
    fd.append("file", file);
    const token = getToken();
    const r = await fetch(`/api/skills/upload${overwrite ? "?overwrite=true" : ""}`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || `上传失败(${r.status})`);
    return body;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (
    name: string,
    meta: { mcps?: string[]; description?: string; license?: string; compatibility?: string },
  ) => put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) => post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  skillFiles: (name: string) => get<{ files: string[] }>(`/skills/${name}/files`).then((r) => r.files),
  readSkillFile: (name: string, file: string) =>
    get<{ content: string; file: string }>(`/skills/${name}/files/${file}`).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) =>
    put<{ ok: boolean }>(`/skills/${name}/files/${file}`, { content }),
  deleteSkillPath: (skill: string, path: string) => del<{ deleted: string }>(`/skills/${skill}/files/${path}`),
  skillUsage: (name: string, limit = 50) =>
    get<{ calls: SkillCall[] }>(`/skills/${name}/usage?limit=${limit}`).then((r) => arr(r.calls)),
  missingSkills: (limit = 20) =>
    get<{ missing: MissingSkill[] }>(`/skills/missing?limit=${limit}`).then((r) => arr(r.missing)),

  // ---- knowledge (思维层知识库，人 + Agent 共读) ----
  knowledge: () => get<{ items: KnowledgeItem[] }>("/knowledge").then((r) => arr(r.items)),
  readKnowledge: (path: string) =>
    get<KnowledgeDetail>(`/knowledge/${path.split("/").map(encodeURIComponent).join("/")}`),
  createKnowledge: (body: KnowledgeWrite) => post<{ path: string }>("/knowledge", body),
  updateKnowledge: (path: string, body: KnowledgeWrite) =>
    put<{ ok: boolean; path: string }>(`/knowledge/${path.split("/").map(encodeURIComponent).join("/")}`, body),
  deleteKnowledge: (path: string) =>
    del<{ ok: boolean; deleted: string }>(`/knowledge/${path.split("/").map(encodeURIComponent).join("/")}`),

  // ---- visibility (MCP resource side) ---- (agent ids are strings per spec)
  resourceVisibility: (kind: string, id: number) =>
    get<{ agents: string[] }>(`/visibility/${kind}/${id}`).then((r) => arr(r.agents)),
  toggleVisibility: (agentId: string, kind: string, resourceId: number, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/toggle", { agent_id: agentId, kind, resource_id: resourceId, visible }),

  // ---- visibility (Skill，按名称) ----
  skillVisibility: (name: string) => get<{ agents: string[] }>(`/visibility/skill/${name}`).then((r) => arr(r.agents)),
  toggleSkillVisibility: (agentId: string, skillName: string, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/skill/toggle", { agent_id: agentId, skill_name: skillName, visible }),

  // ---- intercept rules ----
  interceptRules: () => get<{ rules: InterceptRule[] }>("/intercept/rules").then((r) => arr(r.rules)),
  createInterceptRule: (rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    post<InterceptRule>("/intercept/rules", rule),
  updateInterceptRule: (id: number, rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    put<InterceptRule>(`/intercept/rules/${id}`, rule),
  deleteInterceptRule: (id: number) => del<{ deleted: number }>(`/intercept/rules/${id}`),
  toggleInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/intercept/rules/${id}/toggle`, { enabled }),
  // 规则变更审计链（只读）：谁在何时创建/修改/删除/切换了哪条规则 + 链完整性。
  interceptRuleChanges: (limit = 200) =>
    get<{ items: RuleChange[]; chain_ok: boolean; broken_at: number; total: number }>(
      `/intercept/rule-changes?limit=${limit}`,
    ),

  // ---- asset intercept rules（资产拦截：全局黑名单） ----
  assetInterceptRules: () => get<{ rules: AssetInterceptRule[] }>("/asset-intercept/rules").then((r) => arr(r.rules)),
  createAssetInterceptRule: (rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    post<AssetInterceptRule>("/asset-intercept/rules", rule),
  updateAssetInterceptRule: (id: number, rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    put<AssetInterceptRule>(`/asset-intercept/rules/${id}`, rule),
  deleteAssetInterceptRule: (id: number) => del<{ deleted: number }>(`/asset-intercept/rules/${id}`),
  toggleAssetInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/asset-intercept/rules/${id}/toggle`, { enabled }),

  // ---- intercept pending (ask) ----
  interceptPending: () => get<{ pending: InterceptPending[] }>("/intercept/pending").then((r) => arr(r.pending)),
  interceptGetOne: (id: number) => get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied") =>
    post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, { decision }),
  interceptExecution: (id: number, conversationId?: number) =>
    get<import("@/lib/types").InterceptExecution>(
      `/intercept/history/${id}/execution${conversationId ? `?conversation=${conversationId}` : ""}`,
    ),
  interceptDetail: (id: number) => get<InterceptDetail>(`/intercept/history/${id}`),
  interceptHistory: () => get<{ items: InterceptApprovalRow[] }>("/intercept/history").then((r) => arr(r.items)),
  // 清理已决定的审批历史（pending 活跃审批永不删除）。可选按任务/时间缩小范围。
  interceptClearHistory: (opts: { taskId?: string; before?: string } = {}) => {
    const params = new URLSearchParams();
    if (opts.taskId) params.set("task_id", opts.taskId);
    if (opts.before) params.set("before", opts.before);
    const qs = params.toString();
    return del<{ deleted: number }>(`/intercept/history${qs ? `?${qs}` : ""}`);
  },
  interceptHistoryPage: (page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/history?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),
  interceptTask: (taskId: string) =>
    get<{ items: InterceptApprovalRow[] }>(`/intercept/task/${encodeURIComponent(taskId)}`).then((r) => arr(r.items)),
  interceptTaskPage: (taskId: string, page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/task/${encodeURIComponent(taskId)}?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),

  // ---- intercept tool-config (全局工具拦截范围) ----
  interceptGetToolConfig: async (): Promise<{ enabled_tools: string[] }> => {
    const token = getToken();
    const r = await fetch("/api/intercept/tool-config", {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  interceptSetToolConfig: async (enabledTools: string[]): Promise<void> => {
    const token = getToken();
    const r = await fetch("/api/intercept/tool-config", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ enabled_tools: enabledTools }),
    });
    if (!r.ok) throw new Error(await r.text());
  },

  // ---- intercept LLM judge (模型兜底审批,全局配置) ----
  interceptGetJudgeConfig: () => get<JudgeConfig>("/intercept/judge"),
  interceptSetJudgeConfig: (cfg: JudgeConfig) => put<{ ok: boolean }>("/intercept/judge", cfg),
  interceptJudgeUsage: (days = 30) => get<JudgeUsage>(`/intercept/judge/usage?days=${days}`),
  interceptResetJudgeUsage: () => del<{ ok: boolean; deleted: number }>("/intercept/judge/usage"),

  // ---- commands (tool execution history, any tool) ----
  commands: (params?: { task?: string; q?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    sp.set("page", String(params?.page ?? 0));
    sp.set("size", String(params?.size ?? 50));
    return get<{ commands: CommandRecord[]; total: number }>(`/commands?${sp}`);
  },
  // 各工具调用次数；沿用列表的 task/q 筛选，统计的是整个结果集而非当前页。
  commandStats: (params?: { task?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    return get<{ stats: ToolStat[] }>(`/commands/stats?${sp}`);
  },

  // ---- LLM records ----
  llmRecords: (params?: { model?: string; session?: string; task?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.model) sp.set("model", params.model);
    if (params?.session) sp.set("session", params.session);
    if (params?.task) sp.set("task", params.task);
    if (params?.page !== undefined) sp.set("page", String(params.page));
    sp.set("size", String(params?.size ?? 50));
    return get<{ records: LLMRecordItem[]; total: number }>(`/llm/records?${sp}`);
  },
  llmRecordDetail: (id: number) => get<LLMRecordDetail>(`/llm/records/${id}`),
  llmTasks: () => get<{ tasks: LLMTask[] }>(`/llm/records/tasks`),
  llmRecordsDeleteTask: (task: string) => del<{ deleted: number }>(`/llm/records?task=${encodeURIComponent(task)}`),
  // 按模型聚合本任务的 token 用量（来自常开的 llm_usage 计量账本，逐次调用精确，
  // per-agent 绑定 / 轮询 / 中断消耗都覆盖）。
  tokensByModel: (task: string) =>
    get<{ models: ModelTokenStat[]; token_limit: number }>(`/llm/records/by-model?task=${encodeURIComponent(task)}`),

  // ---- 外部大库（只读）----
  // 规模与加载状态（GET /api/kb）：embedded A 轨 + big B 轨状态。
  kb: () => get<KBStats>("/kb"),
  // 大库查询（GET /api/kb/query）：kind=cve_product 传 q；cve_detail 传 cve；
  // osv 传 q 或 cve 或 ecosystem。limit 可选。
  kbQuery: (params: { kind: string; q?: string; cve?: string; ecosystem?: string; limit?: number }) => {
    const sp = new URLSearchParams({ kind: params.kind });
    if (params.q) sp.set("q", params.q);
    if (params.cve) sp.set("cve", params.cve);
    if (params.ecosystem) sp.set("ecosystem", params.ecosystem);
    if (params.limit) sp.set("limit", String(params.limit));
    return get<KBQueryResult>(`/kb/query?${sp.toString()}`);
  },
  // 增量情报层：手动新增/更新一条。
  kbIntelUpsert: (item: KBIntelItem) => post<{ ok: boolean; cve: string }>("/kb/intel", item),
  // 增量情报层：删除一条。
  kbIntelDelete: (cve: string) => post<{ ok: boolean; deleted: string }>("/kb/intel/delete", { cve }),
  // 增量情报层：批量导入/更新并写 last_sync（保持最新）。
  kbIntelSync: (items: KBIntelItem[], sync?: string) =>
    post<{ ok: boolean; upserted: number; last_sync: string }>("/kb/intel/sync", { items, sync }),
  // 情报更新：后端直接调 NVD/OSV 官方 API。check=true 只查有多少新情报不写入。
  kbIntelFetch: (days: number, source: "all" | "nvd" | "osv", check = false) =>
    post<KBIntelFetchResult>("/kb/intel/fetch", { days, source, check }),

  // ---- 一键更新 ----
  // 检查以后端为准：下载是后端做的，浏览器能连 GitHub 而服务器连不上的情况很常见
  // （服务器在内网、代理只配在浏览器上），那时点更新必然失败。
  // 后端对 GitHub 的查询结果有 30 分钟缓存（未认证的 GitHub API 是 60 次/小时/IP，
  // 顶栏每次整页加载都会查一次，不缓存会很快耗光配额）。force=true 强制回源，
  // 留给用户显式点「检查更新」时用。
  checkUpdate: (force = false) => get<UpdateCheck>(`/update/check${force ? "?force=1" : ""}`),
  // 202 即返回，实际下载在后台跑，进度走 /api/update/stream。
  applyUpdate: () => post<{ ok: boolean; target: string }>(`/update/apply`),
  rollbackUpdate: () => post<{ ok: boolean }>(`/update/rollback`),

  // ---- 治理中心（统一治理事件链） ----
  governanceEvents: (limit = 200, scope = "", kind = "") =>
    get<{ items: GovernanceEvent[]; chain_ok: boolean; broken_at: number; total: number }>(
      `/governance/events?limit=${limit}&scope=${encodeURIComponent(scope)}&kind=${encodeURIComponent(kind)}`,
    ),
  governanceVerify: () => get<GovernanceVerify>("/governance/verify"),
  governanceCausality: (id: number) =>
    get<{ anchor: GovernanceEvent; downstream: GovernanceEvent[] }>(`/governance/causality/${id}`),
  governanceRuleVersions: (scope = "command") =>
    get<{ items: RuleVersion[] }>(`/governance/rules/versions?scope=${encodeURIComponent(scope)}`),
  governanceCaptureBaseline: (scope: string) =>
    post<{ baseline: GovernanceEvent }>(`/governance/rules/baseline?scope=${encodeURIComponent(scope)}`, {}),
  governanceLiveness: (taskID: string) => get<TaskLiveness>(`/governance/liveness/${taskID}`),
  // 自治档位：作用于拦截裁决（manual/smart/autonomous），入口放在拦截规则页。
  governanceAutonomy: () => get<{ autonomy: "manual" | "smart" | "autonomous"; raw: string }>("/governance/autonomy"),
  setGovernanceAutonomy: (autonomy: "manual" | "smart" | "autonomous") =>
    put<{ autonomy: string }>("/governance/autonomy", { autonomy }),
  // 授权凭证：按任务绑定。声明文本与哈希由后端生成，前端只读回显。
  governanceAuthorization: (taskId: string) =>
    get<AuthorizationResponse>(`/governance/authorization/${encodeURIComponent(taskId)}`),
  saveGovernanceAuthorization: (auth: {
    task_id: string;
    document_ref: string;
    authorizer: string;
    scope_text: string;
    scope_assets: string[];
    window_start: number;
    window_end: number;
    approver_sig: string;
  }) => post<{ authorization: Authorization }>("/governance/authorization", auth),
  governanceSignatureStatus: () =>
    get<{ hmac_enabled: boolean; chain_ok: boolean; broken_at: number; total: number }>("/governance/signature-status"),
};
