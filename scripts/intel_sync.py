#!/usr/bin/env python3
"""漏洞情报增量同步：从 NVD / OSV 官方 API 拉取最近 N 天的 CVE，写入 RAPIER 增量情报层。

保持最新的两种方式：
  1) 直接推送到运行中的服务（需登录态 cookie 或 --token）：
       python3 scripts/intel_sync.py --days 7 --push http://127.0.0.1:59958
  2) 先导出 JSON，再到前端「批量同步」对话框粘贴导入：
       python3 scripts/intel_sync.py --days 7 --out intel-latest.json

数据源（均为官方公开 API，无需第三方依赖）：
  - OSV  https://api.osv.dev/v1/querybulk        免费、无 key
  - NVD  https://services.nvd.nist.gov/rest/json/cves/2.0  可选 key（NVD_API_KEY），无 key 限流约 5 请求/30s

用法：
  python3 scripts/intel_sync.py --days 7                    # 拉取最近 7 天，输出 JSON 到 stdout
  python3 scripts/intel_sync.py --since 2026-12-01          # 指定起始日期
  python3 scripts/intel_sync.py --days 30 --source osv      # 只用 OSV
  python3 scripts/intel_sync.py --days 30 --source nvd      # 只用 NVD
  python3 scripts/intel_sync.py --days 7 --push http://127.0.0.1:59958 --token <JWT>
  python3 scripts/intel_sync.py --days 7 --out intel.json

注意：API 按「发布/修改时间」窗口拉取，窗口内的 CVE 会被整体覆盖写入增量层
（与底座按 CVE 合并，增量优先）。重复运行是幂等的。
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_QUERYBULK_URL = "https://api.osv.dev/v1/querybulk"
RAPIER_SYNC_PATH = "/api/kb/intel/sync"

UA = "RAPIER-intel-sync/1.0 (+standard-library)"


def log(msg: str) -> None:
    print(f"[intel-sync] {msg}", file=sys.stderr)


def http_json(url: str, data: bytes | None = None, headers: dict | None = None,
              timeout: int = 60) -> dict:
    h = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h,
                                 method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


# ---------------- NVD ----------------

def nvd_severity(cve: dict) -> tuple[str, str, float]:
    """从 NVD CVE 取 (severity, cvss_vector, score)，优先 CVSS v3.1。"""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if not arr:
            continue
        cvss = arr[0].get("cvssData", {})
        sev = (cvss.get("baseSeverity") or arr[0].get("baseSeverity") or "").upper()
        vec = cvss.get("vectorString", "")
        score = float(cvss.get("baseScore") or 0)
        return sev, vec, score
    return "", "", 0.0


def fetch_nvd(start: datetime, end: datetime, max_results: int, key: str) -> list[dict]:
    items: list[dict] = []
    idx = 0
    headers = {"apiKey": key} if key else {}
    while idx < max_results:
        params = {
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": "2000",
            "startIndex": str(idx),
        }
        url = NVD_URL + "?" + urllib.parse.urlencode(params)
        try:
            payload = http_json(url, headers=headers, timeout=90)
        except urllib.error.HTTPError as e:
            log(f"NVD HTTP {e.code}: {e.reason}（无 key 时限流常见，加大间隔或设 NVD_API_KEY）")
            break
        except Exception as e:
            log(f"NVD 请求失败：{e}")
            break
        vulns = payload.get("vulnerabilities", [])
        for v in vulns:
            c = v.get("cve", {})
            cid = c.get("id", "")
            if not cid:
                continue
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"),
                        c["descriptions"][0]["value"] if c.get("descriptions") else "")
            sev, vec, score = nvd_severity(c)
            refs = [r.get("url", "") for r in c.get("references", []) if r.get("url")]
            weak = [w.get("description", [{}])[0].get("value", "")
                    for w in c.get("weaknesses", []) if w.get("description")]
            cwe = next((x for x in weak if x.startswith("CWE-")), weak[0] if weak else "")
            published = (c.get("published") or "")[:10]
            items.append({
                "cve": cid, "summary": desc, "severity": sev,
                "cvss_vector": vec, "cvss_score": score, "cwe": cwe,
                "attack_vector": "", "products": [], "vendors": [],
                "references": refs[:20], "published": published, "source": "nvd",
            })
        total = payload.get("totalResults", 0)
        idx += len(vulns)
        log(f"NVD 拉取 {idx}/{total}")
        if not vulns or idx >= total:
            break
        time.sleep(6 if key else 8)  # 尊重 NVD 限流
    return items


# ---------------- OSV ----------------

def fetch_osv(cve_ids: list[str]) -> list[dict]:
    """按 CVE 编号批量查 OSV，补齐生态包信息（一个 CVE 可能多条）。"""
    out: list[dict] = []
    # querybulk 单次上限 1000 个 id
    for i in range(0, len(cve_ids), 1000):
        batch = cve_ids[i:i + 1000]
        data = json.dumps({"ids": batch}).encode("utf-8")
        try:
            payload = http_json(OSV_QUERYBULK_URL, data=data,
                                headers={"Content-Type": "application/json"}, timeout=90)
        except Exception as e:
            log(f"OSV 请求失败：{e}")
            continue
        for resp in payload.get("results", []):
            vuln = resp.get("vuln")
            if not vuln:
                continue
            aliases = vuln.get("aliases", [])
            cve = next((a for a in aliases if a.startswith("CVE-")), vuln.get("id", ""))
            if not cve.startswith("CVE-"):
                continue
            pkgs, ecos = [], []
            for a in vuln.get("affected", []):
                p = a.get("package", {})
                if p.get("name"):
                    pkgs.append(p["name"])
                if p.get("ecosystem"):
                    ecos.append(p["ecosystem"])
            sev = ""
            for s in vuln.get("severity", []):
                if s.get("score", "").startswith("CVSS"):
                    sev = (vuln.get("database_specific", {}) or {}).get("severity", "").upper()
                    break
            refs = [r.get("url", "") for r in vuln.get("references", []) if r.get("url")]
            out.append({
                "cve": cve, "summary": (vuln.get("summary") or vuln.get("details") or "")[:2000],
                "severity": sev, "cvss_vector": "", "cvss_score": 0, "cwe": "",
                "attack_vector": "", "products": sorted(set(pkgs))[:50],
                "vendors": sorted(set(ecos)), "references": refs[:20],
                "published": (vuln.get("published") or "")[:10], "source": "osv",
            })
    return out


# ---------------- 合并与推送 ----------------

def merge_by_cve(items: list[dict]) -> list[dict]:
    """同 CVE 多条（NVD + OSV）合并成一条：字段互补，非空优先。"""
    merged: dict[str, dict] = {}
    for it in items:
        cve = it["cve"]
        if cve not in merged:
            merged[cve] = dict(it)
            continue
        cur = merged[cve]
        for k, v in it.items():
            if not v:
                continue
            if isinstance(v, list):
                cur[k] = list(dict.fromkeys((cur.get(k) or []) + v))[:50]
            elif not cur.get(k):
                cur[k] = v
    return list(merged.values())


def push_to_rapi(base: str, items: list[dict], token: str) -> None:
    """POST 到 /api/kb/intel/sync，需登录态。"""
    url = base.rstrip("/") + RAPIER_SYNC_PATH
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = json.dumps({"items": items, "sync": datetime.now(timezone.utc).isoformat()}).encode("utf-8")
    try:
        payload = http_json(url, data=body, headers=headers, timeout=120)
        log(f"推送成功：upserted={payload.get('upserted')} last_sync={payload.get('last_sync')}")
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")
        log(f"推送失败 HTTP {e.code}: {detail[:300]}")
        sys.exit(2)
    except Exception as e:
        log(f"推送失败：{e}")
        sys.exit(2)


def main() -> None:
    ap = argparse.ArgumentParser(description="从 NVD/OSV 拉取最新 CVE 并写入 RAPIER 增量情报层")
    ap.add_argument("--days", type=int, default=7, help="拉取最近 N 天发布的 CVE（默认 7）")
    ap.add_argument("--since", help="起始日期 YYYY-MM-DD（覆盖 --days）")
    ap.add_argument("--until", help="结束日期 YYYY-MM-DD（默认现在）")
    ap.add_argument("--source", choices=["all", "nvd", "osv"], default="all", help="数据源（默认 all）")
    ap.add_argument("--max", type=int, default=5000, help="NVD 最多拉取条数（默认 5000）")
    ap.add_argument("--out", help="输出 JSON 到文件（缺省输出 stdout）")
    ap.add_argument("--push", help="直接推送到 RAPIER 服务基址，如 http://127.0.0.1:59958")
    ap.add_argument("--token", default=os.environ.get("RAPIER_TOKEN", ""),
                    help="JWT token（或环境变量 RAPIER_TOKEN；也支持浏览器 cookie）")
    args = ap.parse_args()

    end = datetime.strptime(args.until, "%Y-%m-%d").replace(tzinfo=timezone.utc) if args.until \
        else datetime.now(timezone.utc)
    start = datetime.strptime(args.since, "%Y-%m-%d").replace(tzinfo=timezone.utc) if args.since \
        else end - timedelta(days=args.days)
    log(f"窗口：{start.date()} ~ {end.date()}，源={args.source}")

    items: list[dict] = []
    if args.source in ("all", "nvd"):
        items += fetch_nvd(start, end, args.max, os.environ.get("NVD_API_KEY", ""))
    # OSV 没有「按发布日期批量查」端点，这里用 NVD 结果里的 CVE 反查 OSV 补齐包信息。
    if args.source in ("all", "osv"):
        cve_ids = list(dict.fromkeys(it["cve"] for it in items)) if items else []
        if cve_ids:
            osv_items = fetch_osv(cve_ids)
            if args.source == "all":
                # 合并 OSV 的包/生态信息进 NVD 主记录。
                by_cve = {it["cve"]: it for it in osv_items}
                for it in items:
                    o = by_cve.get(it["cve"])
                    if o:
                        for k in ("products", "vendors"):
                            if o.get(k):
                                it[k] = list(dict.fromkeys((it.get(k) or []) + o[k]))[:50]
                        if not it.get("severity") and o.get("severity"):
                            it["severity"] = o["severity"]
            else:
                items += osv_items
        else:
            log("OSV 反查需要 NVD 先产出 CVE 列表；单独用 OSV 请加 --since 并先用 NVD。")
    if args.source == "all":
        items = merge_by_cve(items)

    log(f"共整理 {len(items)} 条情报")
    text = json.dumps(items, ensure_ascii=False, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
        log(f"已写入 {args.out}")
    elif not args.push:
        print(text)

    if args.push:
        push_to_rapi(args.push, items, args.token)


if __name__ == "__main__":
    main()
