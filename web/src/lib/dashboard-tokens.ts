// Pure dashboard token-filter logic. Kept separate from the React page so the
// profile/range wiring can be unit-tested without a browser: the previous bug
// was caused by folding every unmatched profile into one "default" profile,
// which made clicking a different card show somebody else's numbers.

export const ALL_TOKENS = "__all__";
export const UNKNOWN_PROFILE = "未标注配置";

export type TokenRangeKey = "today" | "7d" | "30d" | "6m" | "1y";

export const TOKEN_RANGES: { key: TokenRangeKey; label: string; hint: string }[] = [
  { key: "today", label: "当天", hint: "当天" },
  { key: "7d", label: "7天", hint: "近 7 天" },
  { key: "30d", label: "30天", hint: "近 30 天" },
  { key: "6m", label: "6月", hint: "近 6 月" },
  { key: "1y", label: "一年", hint: "近一年" },
];

export interface TokenBucket {
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
  tasks: number;
}

export interface DailyPoint {
  date: string;
  input: number; // uncached input (stack bar segment)
  output: number;
  cacheRead: number;
  tasks: number;
}

export interface DashboardProfile {
  id: number | string;
  name: string;
  is_default?: boolean;
}

export interface UsageProfileRow {
  profile_name: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  tasks: number;
}

export interface UsageDayRow {
  profile_name: string;
  date: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  tasks?: number;
}

const dayFormatter = new Intl.DateTimeFormat("en-US", {
  timeZone: "Asia/Shanghai",
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
});

/** Calendar day key in the same timezone the backend buckets by. */
export function dayKey(ts: string | number | Date): string {
  const d = ts instanceof Date ? ts : typeof ts === "number" ? new Date(ts * 1000) : new Date(ts);
  if (Number.isNaN(d.getTime())) return "";
  const parts = dayFormatter.formatToParts(d);
  const get = (type: string) => parts.find((p) => p.type === type)?.value ?? "";
  return `${get("year")}-${get("month")}-${get("day")}`;
}

function shiftMonths(d: Date, delta: number): Date {
  const index = d.getUTCMonth() + delta;
  const year = d.getUTCFullYear() + Math.floor(index / 12);
  const month = ((index % 12) + 12) % 12;
  const lastDay = new Date(Date.UTC(year, month + 1, 0)).getUTCDate();
  return new Date(Date.UTC(year, month, Math.min(d.getUTCDate(), lastDay)));
}

/** First calendar day included by a range button, inclusive. */
/**
 * 根据已有数据的最早日期推荐一个贴合的时间窗，避免默认 30 天但数据只有一个月
 * 时右半幅全空。只在用户尚未手动选择时套用（页面用一个 touched 标志控制）。
 * 无有效日期返回 null（保持现状）。
 */
export function suggestTokenRange(daily: UsageDayRow[], now: Date = new Date()): TokenRangeKey | null {
  let earliest = "";
  for (const d of daily) {
    if (!d.date) continue;
    if (!earliest || d.date < earliest) earliest = d.date;
  }
  if (!earliest) return null;
  const today = dayKey(now);
  if (earliest >= today) return "today";
  const days = Math.round((now.getTime() - new Date(`${earliest}T00:00:00`).getTime()) / 86400000) + 1;
  if (days <= 7) return "7d";
  if (days <= 30) return "30d";
  if (days <= 183) return "6m";
  return "1y";
}

export function rangeStartKey(range: TokenRangeKey, now: Date = new Date()): string {
  const [y, m, d] = dayKey(now).split("-").map(Number);
  const today = new Date(Date.UTC(y, m - 1, d));
  switch (range) {
    case "today":
      return dayKey(now);
    case "7d":
      return new Date(today.getTime() - 6 * 86400_000).toISOString().slice(0, 10);
    case "30d":
      return new Date(today.getTime() - 29 * 86400_000).toISOString().slice(0, 10);
    case "6m":
      return shiftMonths(today, -6).toISOString().slice(0, 10);
    case "1y":
      return shiftMonths(today, -12).toISOString().slice(0, 10);
  }
}

function enumerateDays(start: string, end: string): string[] {
  const out: string[] = [];
  if (!start || !end || start > end) return out;
  const [y, m, d] = start.split("-").map(Number);
  const cursor = new Date(Date.UTC(y, m - 1, d));
  // 400 days keeps the longest range (1 year) complete with room for leap years.
  for (let i = 0; i < 400 && cursor.toISOString().slice(0, 10) <= end; i++) {
    out.push(cursor.toISOString().slice(0, 10));
    cursor.setUTCDate(cursor.getUTCDate() + 1);
  }
  return out;
}

function normalizeName(name: string | undefined): string {
  return name?.trim() || UNKNOWN_PROFILE;
}

function emptyBucket(): TokenBucket {
  return { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, tasks: 0 };
}

/**
 * All-time totals keyed by profile NAME. Name is the canonical identity:
 * llm_usage stores names, and multiple profiles may be active at once. Rows
 * whose name is no longer backed by a profile stay in their own bucket instead
 * of being silently merged into one "default" profile.
 */
export function buildTokenBuckets(params: { usageByProfile: UsageProfileRow[] }): Map<string, TokenBucket> {
  const out = new Map<string, TokenBucket>();
  for (const p of params.usageByProfile) {
    const key = normalizeName(p.profile_name);
    const prev = out.get(key) ?? emptyBucket();
    out.set(key, {
      input: prev.input + p.input_tokens,
      output: prev.output + p.output_tokens,
      cacheRead: prev.cacheRead + p.cache_read_tokens,
      cacheWrite: prev.cacheWrite + p.cache_write_tokens,
      tasks: prev.tasks + (p.tasks || 0),
    });
  }
  return out;
}

/** Tabs: 全部 + every configured profile + historical/unmatched names. */
export function tokenTabNames(profiles: DashboardProfile[], buckets: Map<string, TokenBucket>): string[] {
  const names: string[] = [];
  const seen = new Set<string>();
  for (const p of profiles) {
    if (p.name && !seen.has(p.name)) {
      seen.add(p.name);
      names.push(p.name);
    }
  }
  for (const name of [...buckets.keys()].sort()) {
    if (!seen.has(name)) {
      seen.add(name);
      names.push(name);
    }
  }
  return names;
}

export function sumBuckets(buckets: Map<string, TokenBucket>, tab: string): TokenBucket {
  if (tab === ALL_TOKENS) {
    const total = emptyBucket();
    for (const v of buckets.values()) {
      total.input += v.input;
      total.output += v.output;
      total.cacheRead += v.cacheRead;
      total.cacheWrite += v.cacheWrite;
      total.tasks += v.tasks;
    }
    return total;
  }
  return buckets.get(tab) ?? emptyBucket();
}

/**
 * Daily series for the selected (profile, range). Every day in the range is
 * present, including zero days, so "7天" always shows exactly seven bars and
 * the X axis ticks agree with the button the operator clicked.
 */
export function buildDailySeries(params: {
  daily: UsageDayRow[];
  tab: string;
  range: TokenRangeKey;
  now?: Date;
}): DailyPoint[] {
  const { daily, tab, range, now = new Date() } = params;
  const start = rangeStartKey(range, now);
  const end = dayKey(now);
  const matches = (name: string) => tab === ALL_TOKENS || name === tab;
  const acc = new Map<string, { input: number; output: number; cacheRead: number; tasks: number }>();
  for (const d of daily) {
    if (!matches(normalizeName(d.profile_name))) continue;
    if (!d.date || d.date < start || d.date > end) continue;
    const prev = acc.get(d.date) ?? { input: 0, output: 0, cacheRead: 0, tasks: 0 };
    acc.set(d.date, {
      input: prev.input + d.input_tokens,
      output: prev.output + d.output_tokens,
      cacheRead: prev.cacheRead + d.cache_read_tokens,
      tasks: prev.tasks + (d.tasks ?? 0),
    });
  }
  return enumerateDays(start, end).map((date) => {
    const v = acc.get(date) ?? { input: 0, output: 0, cacheRead: 0, tasks: 0 };
    return {
      date,
      input: Math.max(0, v.input - v.cacheRead),
      output: v.output,
      cacheRead: v.cacheRead,
      tasks: v.tasks,
    };
  });
}

/** Summary metrics derived from the exact same range+profile slice as the chart. */
export function summarizeSeries(series: DailyPoint[]): TokenBucket {
  const out = emptyBucket();
  for (const d of series) {
    out.input += d.input + d.cacheRead;
    out.output += d.output;
    out.cacheRead += d.cacheRead;
    out.tasks += d.tasks;
  }
  return out;
}
