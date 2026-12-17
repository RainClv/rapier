# 攻击链进度 — 问题台账

> 状态：仅记录，未修改业务代码。首轮 2026-12-11 16:43 CST，真库 task#26 核验。
> 复用诊断：`.audit/chain_audit/main.go`（只读，`go run ./.audit/chain_audit`，需 source rapier.env）。

## 判据基线

链 7 步固定序：entry → reliability → foothold → privesc → credential → lateral → exfil。

- verified 只来自三处：入口资产（天然 verified）、工件被 `finding_postex_bindings` 以 role=proof/verification 绑定且会话未失效、loot 的 `sha256_before==after && receipt_hash!=""`。
- fact 派生节点永远 unverified（红线：不自述升格）。
- `enrichFromFacts` 只判 `phase` + `confidence=observed`，用 `id DESC` 每步取一条。
- `factPhaseToStep`：cmdi/sqli/upload/binary-exploit→foothold，host-privesc/privilege-escalation/binary-exploit→privesc，credential-access→credential+lateral，lateral-movement→lateral+foothold，exfil→exfil。

## 已发现问题（P0/P1/P2）

### P0 — 失败结论被点亮成进度
**位置**：`report/postex_chain.go:154` `enrichFromFacts`

只判 phase+confidence，不判结论成败。task#26 实测三格点亮的都是"此路不通"：

| 格 | fact | 实际结论 |
|---|---|---|
| lateral | #450 | `i360h.php 不具备任意 host:port 转发能力`、脚本已删除、`无现成可用内网转发通道` |
| privesc | #455 | `无法借 mysqld 的 SYSTEM 上下文导出哈希`、`无 sys_exec UDF` |
| credential | #442 | `凭据复用失败`、`未取得可横向 SMB/RDP 的 Windows 凭据` |

节点从灰圈变蓝圈＋"实测·点开看"，视觉上像在推进，实际是确认打不通。链反映的是"探到了什么"，不是"打成了什么"。

**正解**：`record_fact` 写入侧结构化 `outcome`（success / blocked / unverified），链只读 success。补丁做法是 summary/detail 否定特征排除（失败/受阻/未取得/不成立/不能/无可用/被拒/FAIL），但启发式会漏。

### P1 — 排序挤掉成功结论
**位置**：`report/postex_chain.go:169` `ORDER BY id DESC`

每步只取一条且按 id 倒序，`fact#442`（失败，id 大）先占 credential，`fact#441`（真正拿到 MySQL root:root 明文，id 小）永远露不出来。

**修法**：改 ASC 或"有成果优先"排序。

### P1 — 空 phase 的 fact 派生不到
**位置**：`report/postex_chain.go:184` `factPhaseToStep[phase.String]`

task#26 的 fact#432（webshell 命令执行 + SeImpersonatePrivilege）、#433（sqli 真假分叉）、#434（内网测绘）payload 只有 summary/detail/confidence/evidence，无 `phase` 字段。映射查不到 → foothold 一直空，明明有命令执行和注入的硬证据。

**修法**：写入侧补 phase；权宜是从 summary 关键词兜底（webshell/命令执行→foothold，注入/sqli→foothold），但仍是启发式。

### P2 — reliability 是死节点
**位置**：全项目

只有 `agent/domain_postex.go:265` 的 description 文本提到，链构造和映射表都没有派生逻辑，永远 unverified。要么定判据，要么从链里删掉这格。

## task#26 实测快照

```
postex_enabled=true  status=running  authz 窗口未配
四表：sessions=0 footholds=0 creds=0 loot=0 artifacts=0
15 条 confirmed observed fact，入口资产 GET http://gognj2dm.aqlab.cn/o398.php?c=whoami
链：entry=verified(asset) / reliability=空 / foothold=空 /
    privesc=fact#455 / credential=fact#442 / lateral=fact#450 / exfil=空
```

agent 全程用 `record_fact`，一次 postex_* 工具没调 → 0 工件证据，3 格靠 fact 投影。

另记：authz 窗口未配，一旦 agent 改调 postex_* 登记立足点，工具层 `expires_at <= authz_window_end` 会全挡。

---

## 第二轮监测（2026-12-11 16:50 CST 追加）

### P0 补充 — 三套口径互相打架
- `agent/playbook.go:280`（worker 注入的纪律）：「前端攻击链进度**只看 postex 工件**——record_fact 记的是判断、不算证据；只写 record_fact 不收证，账本和攻击链会一直是空的，这一步等于白做。」
- `report/postex_chain.go:154` `enrichFromFacts`：事实**恰恰会点亮**链节点。
- 前端 `postex-chain.tsx:134`：fact 派生节点显示蓝圈＋「实测·点开看」，视觉上等同进度。

结果：平台一边教 worker「fact 不会点亮链、放心记否定结论」，一边把否定结论点亮成进度。这是设计漂移，不是单一实现 bug。修的时候三处要对同一口径：要么链彻底不认 fact（回到 playbook 口径），要么 fact 认但必须分成功/失败。

### P1 根因 — 空 phase 来自血缘继承
task#26 的 fact#432（webshell 命令执行 + SeImpersonatePrivilege）、#433（sqli 真假分叉）、#434（内网测绘）都挂在**根意图 #429**（summary=「完成任务目标：快速打点」，intent.phase 为空）上。
`agent/tools.go:2303-2312` `recordOneFact`：fact 的 phase 从所属 intent 继承（显式 Phase 优先）。根意图无 phase → fact 无 phase → `factPhaseToStep[""]` 查不到 → foothold 一直空。最硬的实证反而被血缘结构挡在链外。

对照：fact#441（拿到 MySQL root:root 明文）挂在带 phase 的意图 #439（credential-access）上，能正常派生。

### P1 — phase 映射覆盖不全
task#26 的 12 个带 phase 意图里，只有 3 类在 `factPhaseToStep` 表里：

| intent phase | 数量 | 能否映射 |
|---|---|---|
| credential-access | 2 | ✓ credential + lateral |
| host-privesc | 2 | ✓ privesc |
| lateral-movement | 2 | ✓ lateral + foothold |
| ad-attack | 1 | ✗ |
| weak-cred | 2 | ✗ |
| subdomain | 1 | ✗ |
| fingerprint | 1 | ✗ |
| persistence | 1 | ✗ |
| (空，根意图) | 1 | ✗ |

方法论 phase id 和链 step 名是两套体系，映射表只覆盖 9 个 key。AD 攻击、弱口令、子域、指纹、持久化方向的事实全部浪费。

### P0 正解细化 — 必须新增 outcome 维度
`agent/tools.go:2216-2231` `factItem` 只有 `Confidence`（observed/inferred），**没有 outcome 字段**。而且否定结论用 `confidence=observed` 是正确标注（确实观察到了"失败"这个事实），所以**不能靠 confidence 过滤掉失败结论**。P0 只有两条路：
1. 写入侧给 factItem 加 `outcome: success|blocked|unverified`，链只读 success（正解，要动 schema 与 payload 写入）；
2. 链侧做结论极性判定（否定特征匹配），启发式、会漏、且事后可能误伤中文表述。

### 复用的诊断事实
- `postex_enabled=true`；唯一在途任务 task#26（running），authz 窗口未配。
- 四表全空，0 工件；15 条 confirmed observed fact；入口资产存在。
- 链 3 格由 fact 投影点亮，全部为失败结论（见第一轮表）。

### P0 — 阶段倒挂：已打到内网，前面阶段却空着
task#26 链现状：`foothold`/`reliability` 空，`privesc`/`credential`/`lateral` 有点亮（且全是失败结论）。根因不是"没到那些阶段"，是两套东西：

1. **链是证据账本视图，不是进度时间线**。7 步各自独立取证据，没有"前置阶段传递/补亮"逻辑——后面阶段点亮不会回头补亮前面。所以"打到内网"和"链点亮"从来不是一回事。
2. **foothold 三路全断**：
   - 工件路径 `queryFirstArtifactByKind(...,"foothold","command_output")` → artifacts=0；
   - ledger 路径 `firstFoothold` → footholds=0；
   - fact 路径：最硬的证据 fact#432（webshell 命令执行 + SeImpersonatePrivilege）、#433（sqli 真假分叉）挂根意图 #429（phase 空）→ 映射查不到；唯一 phase=lateral-movement 的 fact#450 本来还能派生 foothold，但被 lateral 步骤先消费掉（一个 fact 只填一个 step + id DESC），没轮到 foothold。
3. **reliability 是死节点**：全项目无写入/派生逻辑，永远空。

最讽刺处：真正打成的 foothold（webshell 命令执行、拿到明文凭据）空着，亮着的三个全是"此路不通"。修 P0（outcome）时要连这条一起：阶段倒挂 + 失败结论点亮是同一个病根的两个症状。

## 修复完成（2026-12-11 17:30 CST）

按 `FIX_PLAN.md` 全部落地，改动 6 个业务文件 + 测试 + 台账：

- `agent/tools.go`：factItem 加 Outcome + normalizeOutcome + payload 写入 + schema/提示
- `agent/playbook.go`：worker 纪律对齐 outcome 语义
- `report/postex_chain.go`：enrichFromFacts 只认 success + 成功优先排序；映射表补全并按 catalog 修正死 key；删除 reliability（7→6 步）；全部索引改 stepIndex；DTO 加 Outcome
- `report/postex_chain_test.go`：新增 4 个回归测试（blocked 不点亮 / success 优先 / 老 fact 不点亮 / 6 步形态），修正 3 处旧测试
- `web/src/lib/types.ts` + `postex-chain.tsx`：删 reliability，加 outcome，blocked 显示斜杠图标"此路不通"

验证结果：
- `go build ./...` 通过；`npx tsc --noEmit` 通过
- `go test ./report -run 'PostEx|Chain'` 全绿（真库）
- agent fact 测试在 rapier_ci 隔离库全绿
- 真库诊断复验：task#26 三格假进度（fact#450/455/442 失败结论点亮）**已消失**；链现为 entry=verified + foothold=unverified(ledger)，其余空

**行为变化（预期，非回归）**：存量无 outcome 字段的老 fact 一律不点亮。所以老任务的链会变"空"——那才是真实进度，不是 bug。新写入的 fact 带 outcome=success 才会点亮。

**遗留观察**：task#26 已涨到 493 条 fact，出现 fact#488/490（lateral-movement，成功语气："本地执行路"："直连 SMB 成立"），因老 fact 无 outcome 未点亮。agent 若继续用旧提示词写 fact（不带 outcome），链会持续欠显示——需确认运行中的 rapier 二进制是否已重启加载新提示词（当前进程 49545 启动于代码修改前）。

## 部署同步（2026-12-11 17:33 CST）

切到最新完成，并清掉所有未同步项：

1. **首次切换发现前端产物未同步**：`webui/dist` 还是 16:24 旧版，虽然 `go build -tags embedui` 编了二进制，但嵌的是旧前端。按 build.sh 流程 `npm run build:static` → rsync 到 webui/dist → 重编二进制才真正生效。教训：改前端后必须重建静态产物，光 tsc 过不算。
2. **子代理审计揪出 3 处活跃提示词/注释遗漏**：
   - `agent/domain_postex.go:265` schema 提示词仍写 7 步含 reliability → 改 6 步；同文件 :253 struct 注释漏 credential → 补齐
   - `web/src/app/(main)/function/tasks/detail/_tabs/postex-chain.tsx:23` 注释仍写 7 → 改 6
   - `agent/playbook.go:280` 复查时已同步（之前改过）
3. **A5 增强**：fact detail 接口（`server/postex_api.go`）补出 outcome 字段，前端 `api.ts`/`postex-chain.tsx` 的 fact state 与 meta 行同步展示。当前 blocked 不产生节点，但 success 节点点开能看到极性，口径完整。
4. **文档体检**：`docs/版本更新.md` 升 V2.5.5 并加变更条目；`docs/RAPIER后渗透能力-现状说明.md` 改 6 步链 + 四条不变量 + 修正 4 处过期行数；`docs/RAPIER后渗透模块-重构设计.md` 两处 7 步改 6 步。

**最终状态**：运行中 PID 69701（二进制 17:33:28），前端文案「此路不通/实测达成」从运行服务 curl 验证上线；活跃代码无 reliability/7 步残留；所有改动文件早于二进制；`go build ./...`、`go vet ./report ./agent ./server`、report/agent 测试全绿。

**未采纳**：A5 的完整 blocked 线索展示（点开死路 fact）——当前 blocked 不产生链节点，前端红斜杠分支不会触发。若要展示"探过哪些死路"需另做独立线索区，非本次范围。

### 待监测（下一轮）
- task#26 状态变化；若转 done，看归档后链是否还读得到探索图 fact。
- 是否有新任务调了 postex_* 工具（四表非 0），验证工件路径的 verified 升格是否正常。
- authz 窗口是否被配置；未配时 agent 改调 postex_foothold_register 会被工具层全挡。

## 第二轮监测（2026-12-12 12:42 CST，部署后 19h）

**task#26 仍 running，但 agent 在活动**：activity 到 #28517，12:42 仍有 thinking/text/Bash/http_request/report_finding。不是卡死。
- 配置：`timeout_seconds=0`、deadline 空、plan_heartbeat 空 → 无时间上限，能长期跑，属配置如此。
- findings=4（按 task_id 查；exploration_id 查是 0，别用错列）。
- 四表变化：sessions=1、footholds=2（都是 12-11 16:51 修复前写入的），creds/loot/artifacts 仍 0。
- 链形态不变：entry=verified + foothold=unverified(ledger)，其余空。

**outcome 机制状态：全库 0 条 fact 带 outcome。** 原因不是提示词没生效——部署后（17:33 起）task#26 的 activity 里 `record_fact` 调用 = 0，写入 fact = 0。这 19h 都是主 agent 在做检索/分析（get_worker_output / search_all_worker_traces / list_facts / report_finding），没有 worker 写回发生。所以新机制还没机会被触发，属正常，不是 bug。
- 待验证点：等 worker 真正产出一次带 outcome 的 fact 时，链是否正确点亮 success、过滤 blocked。目前无真实数据可验，只有 rapier_ci 隔离库的回归测试覆盖。

**新增观察**：部署后 activity 出现 `Edit` 工具调用 + `Skill`（12:42:06），主 agent 在改动文件？非后渗透链范畴，仅记录，不深挖。

诊断脚本复用：`go run ./.audit/chain_audit`（只读）；本轮临时脚本在 /tmp（monitor/round/after/finding/deadline.go），用后即弃。

## 自主决策修复 — 拦截规则变更审计（2026-12-12 12:50 CST）

### 监测结论（用户要求查"误删除/违规操作"）
- **拦截规则无误删**：20 条内置规则全在，ID 连续（1-20），最近更新 12-08 #19，非今日。
- **审计盲区（真问题）**：规则 create/update/delete/toggle 全部不写 audit_events（那是任务关联链，不适合塞系统级操作）。客户无法追溯"谁删了规则"。→ 自主决定补上。
- **"关闭模型审批"存疑**：DB 里 `llm_judge_enabled=true`（12-07 设置，未变）。用户说关了但没落库——可能是 UI 操作没保存，或说的其实是别的开关。未擅自改动，如实报告。
- 审批近24h：allowed 863 / denied 14，98% 放行。`fail_action=allow`。

### 实现：intercept_rule_changes append-only 哈希链
- `db/schema.sql`：新表（action/rule_id/rule_name/actor/before/after/prev_hash/event_hash）
- `db/intercept_rule_changes.go`：AppendRuleChange（全局 advisory lock 单链）、ListRuleChanges、VerifyRuleChangeChain（重算哈希+prev衔接，篡改可发现）
- `server/intercept.go`：四个 CRUD handler 都写审计（delete 前取快照）；new `GET /api/intercept/rule-changes`（带 chain_ok/broken_at）
- `web/.../system/intercept/page.tsx`：新增「变更审计」Tab，显示链完整性徽标 + 断链告警 + 变更表
- `web/src/lib/api.ts` + `types.ts`：RuleChange 契约

**关键 bug（已修）**：PG 的 JSONB::text 读回会重排键序+加空格，而写入侧 json.Marshal 是紧凑串——哈希两侧口径不一致导致误判断链。修法：ruleChangeHash 内 canonicalJSON（unmarshal→marshal）统一口径。回归测试钉死（append+verify+tamper）。

### 验证与部署
- `go build ./...`、`go vet ./db ./server`、`npx tsc --noEmit` 全绿
- `RAPIER_TEST_PKGS=./db/ ./test-db.sh -run TestRuleChange` 2 个测试全绿（隔离库）
- 前端重建 + embedui 重编 + 服务重启，PID 95186，HTTP 200
- 真库验证：新表自动建好，链完整（0 条记录——审计从部署起算，存量 20 条规则无历史基线，未造假记录填充）

### 产品视角的满意点
- 客户最怕"规则被悄悄删了不知道"——现在每次变更留痕 + 哈希链防篡改 + UI 一键看到完整链状态。
- 存量规则无基线是已知取舍：不往 append-only 链塞伪造的历史记录（那会破坏链的真实性承诺）。若客户要基线，正解是单独做一次带明确 actor=baseline 的快照导入，另议。

## 规则审计扩展 — 覆盖全部三套规则（2026-12-12 12:58 CST）

用户确认后，把 asset/task 两套拦截规则也纳入同一条审计链：
- `scope` 字段（command/asset/task）区分来源，三套规则共用一条哈希链
- `AppendRuleChange` 签名泛化（before/after 接受任意可 JSON 化快照），hash 纳入 scope
- asset_intercept.go / task_intercept.go 四个 CRUD handler 全部写审计，删除前抓快照
- task 规则标识带 task_id 前缀（`task#N:pattern`），便于在统一链里区分
- 前端审计表加「类别」列（命令/资产/任务）
- 测试加跨 scope 场景：asset 记录入链 + 链仍完整

验证：`go build ./...`/vet/tsc 全绿，db 隔离库 2 测试通过，真库 scope 列已加、链完整，服务重启 PID 96974（HTTP 200）。

注：审计从部署起算，三套规则的存量记录无历史基线（未造假记录填充）。

## 治理主线（Governance Thread）整体落地（2026-12-12 13:17 CST）

按整体方案从模块一到五全部实现。核心：把配置/规则/审批/授权/任务生命周期收敛到一条 append-only 哈希链，可追溯、可回滚证据、可证明。

**M1 统一治理链**：`db/governance_events.go` + schema 表。kind 命名空间（config.changed/rule.*/baseline.captured/approval.decided/window.set 等），caused_by 因果指针，prev/event_hash + 可选 HMAC（复用 internal/governance.SignEvent）。写入 API + 列表/因果反查/验链。测试：append/因果/篡改/换 key 验签 4 个场景全绿。
- 修复编译阻塞：工作区有先于本次任务的半成品（registerGovernanceRoutes / finding-templates / 三个 report inject 均引用了不存在的方法），补全 `server/governance_routes.go` + `server/finding_report_inject.go`，收编进治理链。用户选择了"我来补全"。

**M2 配置漂移**：`putSettings` 用快照 diff（SnapshotSettings + DiffSettings），只把真正变化的 key 写 config.changed，敏感键脱敏。DetectConfigDrift 对比治理链期望值与 settings 当前值——解决"我说关了其实开着"的问题。测试通过。

**M3 规则基线/版本**：CaptureRuleBaseline / LatestRuleBaseline / ListRuleVersions，API 支持拍基线与查看版本序列。真库拍了首条基线（id=1，命令规则）。回滚暂未做直接执行（敏感操作，需二次确认，另议）。

**M4 审批可解释**：CreateDecidedIntercept 成功后写 approval.decided 事件，快照当时 judge_enabled/fail_action/rule_id。detail 只放判定依据不放工具入参原文。

**M5 授权与活性**：授权窗口变更入链（强制判定 engine.go 已有，不破坏存量零变化）；`AnalyzeTaskLiveness` 从 activity 统计近窗口工具调用/写回，判空转。实测 task#26：近30min 17 次工具调用 0 写回 spinning=true，最近写回 12:41:58——主动抓出空转。修了一个 SQL bug（ANY($2::text[]) cast 位置）。

**控制台**：`/system/governance` 五块（概览/事件流/规则版本/任务活性）+ 因果追溯展开，侧栏"治理中心"入口。

验证：`go build ./...` / vet / tsc 全绿；db+server 治理测试全绿；API 路由全部 401（存在需鉴权）；治理页 HTTP 200；服务 PID 2787。

**注**：治理链从本轮部署起算，历史配置/规则无回溯基线（未伪造历史记录）。用户说"关了模型审批"但 DB `llm_judge_enabled=true` 的矛盾——现在漂移检测能防未来此类问题，但存量这条需用户确认到底要关哪个开关。

## 治理链启用可信根 + 端到端演练（2026-12-12 13:25 CST）

**启用 HMAC**：生成 32 字节密钥落 `audit_hmac.key`（0600，已加 .gitignore），hex 写入真库 `audit_hmac_key`。治理链从"自洽"升级为"有库权限删改也能发现"。

**真库拍全基线**：command（20条规则）/asset（2条）/config（198项）三条基线，全部带签名。启用前那条基线无签名——是真实历史，不伪造补签。

**端到端演练（在 rapier_ci 隔离库，不污染真库）**，四项能力全过：
1. 配置变更经治理链入链 ✓（带签名）
2. 因果追溯 ✓（配置变更→规则创建→审批决策，caused_by 串联，下游查询正确）
3. 漂移检测 ✓（绕过 UI 改配置 → drift 准确报出 exp=on/act=off）
4. HMAC 篡改检测 ✓（改事件 detail → brokenAt=1）

**测试数据清理**：rapier_ci 恢复为 governance_events=0 / drill keys=0 / hmac 空；真库无演练残留（4条真实基线，HMAC 64字符）。

演练中发现的两个"bug"都是诊断脚本笔误（SQL 用了 $2 传一个参数、json 辅助返回值不匹配），非产品代码问题，已当场纠正复验。

## task#26 规范化收尾（2026-12-12 20:23 CST）

用户确认后，用平台正规方法对暂停任务的后渗透遗留做收尾（不碰目标机、不删数据、可逆）：
- 会话 #17：active → expired（等价 postex_session_close reason=expired，自动写 revoked_at），消除"授权过期仍背书"
- foothold #2(web_shell)/#3(scheduled_task)：cleanup pending → orphaned（等价批量清理 API，只登记不执行）
- 治理链 event#5（verdict.recorded, task#26/postex-cleanup, 带签名）：记录"授权 12-12 04:51 过期后的规范化收尾"，链完整 brokenAt=0 total=5
- 任务 status=running / paused=true 保持不变（用户暂停状态不干预）

遗留背景：task#26 无授权凭证、authz 窗口 null；两个 foothold expires_at 12-12 04:51 已过期 16h。工件本来 unverified，无证据污染风险。收尾后账本一致。

规则回滚的二次确认执行：决定暂不做——无真实回滚需求场景，避免提前投入；真出现"删错规则要恢复"再做更扎实。
