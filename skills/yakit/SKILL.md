---
name: yakit
description: >-
  Yak 引擎技能——端口扫描、服务指纹、HTTP/抓包、Web Fuzz、CVE 查询、资产管理、语法流扫描、YSO gadget/反序列化 payload 生成时用；加载后接入本地 yak MCP，前缀 mcp__yakit__。
mcps: [yakit]
category: tooling
layer: tooling
tags: [tooling, yakit]
---

# Yakit（yak-engine）能力接入

本 skill 接入**本地已编译的 yak 引擎**（`/Users/rainy/yakit-projects/yak-engine/yak`），
通过 MCP stdio 协议暴露 55 个工具。调用时引擎进程由平台按需拉起，用完即收，不需要手工启动。

加载本 skill 后，工具以 `mcp__yakit__<工具名>` 的形式出现（schema 在加载时揭示）。
未加载前这些工具不可见、不可调——**需要时先加载本 skill**。
## 能力分组（按用途选工具，不要遍历）

### 端口与服务识别
- `port_scan` — 目标端口扫描（主力工具）
- `query_ports` — 查询已扫端口结果
- `delete_ports` — 清理端口记录
- `query_fingerprint` — 查询服务指纹规则库
- `create_fingerprint` / `update_fingerprint` / `delete_fingerprint` — 维护指纹规则

### HTTP 流量与抓包（MITM）
- `start_mitm_v2` — 启动 MITM v2 代理（HTTPS 抓包起点）
- `download_mitm_cert` — 下载 MITM CA 证书
- `get_mitm_filter` / `set_mitm_filter` — 读写抓包过滤规则
- `query_http_flow` — 查询抓到的 HTTP 会话
- `set_tag_for_http_flow` — 给流量打标签
- `delete_http_flow` — 删除流量记录
- `query_mitm_replacer_rules` — 查询改包规则

### Web Fuzzer
- `create_web_fuzzer_tab` / `create_web_fuzzer_tabs` — 新建 fuzz 标签页
- `execute_web_fuzzer_tab` — 执行某个标签页的 fuzz
- `query_web_fuzzer_tabs` / `update_web_fuzzer_tab` / `delete_web_fuzzer_tabs` — 标签页管理
- `manage_web_fuzzer_tab_group` — 标签页分组
- `query_web_fuzzer_execution_result` — 取执行结果
- `render_fuzztag` — 渲染 fuzz 标签

### 风险资产管理
- `query_risk` / `query_risks` / `query_new_risks` — 查询风险
- `delete_risk` — 删除风险记录
- `set_tag_for_risk` — 给风险打标签

### CVE 与情报
- `query_cve` — 按条件查 CVE
- `query_dnslog_by_token` / `require_dnslog_domain` / `require_random_port_token` — DNSLog 回连
- `query_random_port_trigger` — 查询回连触发记录

### 语法流静态分析（SSA）
- `syntaxflow_scan` — 对目标执行语法流扫描
- `query_syntaxflow_rule` — 查询语法流规则库
- `query_syntaxflow_result` — 查询扫描结果
- `query_syntaxflow_scan_task` — 查询扫描任务
- `create_syntaxflow_rule` / `update_syntaxflow_rule` — 维护规则

### Codec / 反序列化利用
- `exec_codec` — 执行 codec（解码/编码/反序列化）
- `codec_method_details` — 查询 codec 方法详情
- `get_all_yso_class_generater_options` / `get_all_yso_class_options` / `get_all_yso_gadget_options` — 查询 YSO 可用类与 gadget
- `generate_yso_bytes` — 生成 YSO gadget bytes
- `yso_dump` — dump YSO 信息

### 其他
- `generate_reverse_shell_command` — 生成反弹 shell 命令
- `get_global_reverse_server` — 查询全局反连地址
- `start_facades` — 启动服务伪装
- `get_current_rules` / `set_current_rules` — 读写当前规则
- `get_bridge_log_server` / `set_bridge_log_server` — 日志服务
## 参数速查（yak 的参数名与直觉不一致，照抄这里）

yak 工具的参数名常与直觉相反，**第一次调用建议直接照抄下表**，不要自己猜字段名——
猜错不会报错提示，只会让工具空转（如 `port_scan` 传 `host` 会返回 `empty targets`）。

| 工具 | 关键参数 | 示例 |
|---|---|---|
| `port_scan` | `targets`（数组，非 host）+ `ports`（逗号分隔字符串，非数组）+ `mode` | `{"targets":["127.0.0.1"],"ports":"80,443,18080","mode":"fingerprint"}` |
| `query_ports` | 过滤条件按返回字段名 | `{"host":"127.0.0.1"}` |
| `query_risk` / `query_risks` | 分页 + 过滤字段 | `{"page":1,"page_size":20}` |
| `query_http_flow` | 按 host/port/关键字过滤 | `{"host":"127.0.0.1","port":18080}` |
| `query_cve` | 关键词 + 可选分页 | `{"keyword":"CVE-2021-44228"}` |
| `syntaxflow_scan` | 目标 + 语言 | `{"target":"/path/to/code","language":"go"}` |
| `create_web_fuzzer_tab` | 先建标签再执行 | `{"url":"http://127.0.0.1:18080/","method":"GET","payload":{}}` |
| `exec_codec` | codec 名 + 参数 | `{"codec":"json","params":{}}` |

要点：
- `port_scan` 的 `mode` 默认是 `fingerprint`（TCP connect + 服务指纹，不需要特权，localhost 也能用）；
  `syn` 模式需要 pcap 特权且**不适用于 localhost**。
- `port_scan` 的 `enableCClassScan` 会把目标扩成整个 C 段网段——**默认不要开**。
- 扫描类工具的 `saveToDB` 默认 true，结果会落 yak 侧数据库（不是 RAPIER 的库）。
## 典型流程

**资产侧 → 攻击面**
1. `port_scan` 扫出开放端口
2. `query_ports` 取回结构化结果，落到资产图
3. `query_fingerprint` / 指纹工具确认服务类型与技术栈

**流量侧 → 业务逻辑**
1. `start_mitm_v2` 起代理 → `download_mitm_cert` 取 CA
2. `set_mitm_filter` 限定目标范围
3. `query_http_flow` 分析会话 → `set_tag_for_http_flow` 标记可疑请求

**模糊测试**
1. `create_web_fuzzer_tab` 建标签 → `execute_web_fuzzer_tab` 执行
2. `query_web_fuzzer_execution_result` 取结果

**反序列化**
1. `exec_codec` 试解码 → `codec_method_details` 查方法链
2. `get_all_yso_class_options` 找 gadget → `generate_yso_bytes` 生成 payload
## 边界（必读）

1. **只在已授权目标范围内使用**。本 skill 调起的是**外部本地进程**，不经过平台的出网守卫与自保护机制——
   平台的 `SelfProtectDialControl` / `shellSelfTargetVerdict` 拦不住 yak 自己发的包。
   目标范围必须由你在调用前自行确认属于授权资产，不得对未授权目标发起扫描、抓包或 fuzz。
2. **扫描类工具**（`port_scan`、`http_fuzzer`、`syntaxflow_scan`）会直接对目标发包，
   确认目标后再调；优先小范围验证，不要直接全端口段扫。
3. **MITM 代理**需要客户端信任 CA。不要把 `download_mitm_cert` 得到的证书用于非授权主体。
4. `delete_*` 系列会**删除**引擎侧数据（流量、风险、端口、标签页）。删除前先确认是否还需要取证。
5. `start_mitm_v2`、`start_facades` 会**常驻监听**，用完记得停。
## 工具与平台内建工具的关系

平台内建工具（`http_request`、`record_fact`、`list_assets` 等）负责**结论落库**（资产、事实、漏洞记录），
yakit 负责**产生原始能力**（扫描、流量、fuzz、SSA）。

推荐链路：**yak 产出 → 平台工具落库**。yak 的 `query_risk` / `query_ports` 结果不会自动进平台资产图，
需要用 `record_fact` / `list_assets` 之类把它落成平台可推理的结论。
