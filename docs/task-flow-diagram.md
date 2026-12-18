# RAPIER 任务全生命周期流程图（中文）

> 覆盖：项目架构 → 任务创建 → 并发准入 → 引擎启动 → 规划/执行闭环 → 目标判定 → 收益回执 → 结束态。
> 依据源码：`pkg/server/{server,goals,manager,scheduler,engine,engine_timeout,notifier}.go`、`pkg/agent/{planner,worker,goals,tools_graph,finding_recorder}.go`、`pkg/db/{tasks,finding_traffic,notification,notification_delivery,postex}.go`。图中只标文件与函数名，不写行号——行号随改动漂移，按函数名定位即可。

## 一、总流程图（创建 → 结束，含目标判定与收益回执）

```mermaid
flowchart TD
    subgraph ARCH["① 架构层（单二进制 cmd/rapier · :8091）"]
        WEB["浏览器 Next.js<br/>/api/* + SSE"]
        SRV["pkg/server<br/>Server / Manager / Engine"]
        AG["pkg/agent<br/>goals / planner / worker×N / mainagent"]
        PG[("PostgreSQL<br/>唯一权威源 · 86 表<br/>任务/探索图/资产/finding/规则/审计")]
        SIDE["旁路 data/<br/>流量代理:8099 · 证据 · 转录 · 工件"]
        KB["知识库双轨<br/>A轨embed小库 · B轨大库rapier-big.db"]
        WEB -->|HTTP/SSE| SRV
        SRV --> AG
        AG --> PG
        SRV --> PG
        AG -.旁路.-> SIDE
        AG -.检索.-> KB
    end

    subgraph CREATE["② 任务创建（POST /api/tasks）"]
        C0["HTTP createTask<br/>server.go"] --> C1["校验：来源任务/企业/拦截规则/LLM配置"]
        C1 --> C2["Manager.CreateTaskWithOptions<br/>manager.go"]
        C2 --> C3["pg.CreateTaskWithOptions<br/>写 tasks 行 + 建探索图存储"]
        C3 --> C4["taskFromPG → 加入内存 m.tasks"]
        C4 --> C5["autoBindTargetOnCreate<br/>描述/目标 URL→目标基线绑定"]
        C5 --> C6["launchTask（异步 goroutine,秒建任务）<br/>goals.go"]
    end

    subgraph BOOT["③ 建后引导 launchTask"]
        B1["seed 根资产<br/>解析 URL/IP/域名<br/>拒绝 LLM 网关自保护"] --> B2{"ObjectiveMode=coverage?"}
        B2 -->|是| B3["EnsureUnknownCell<br/>预建 any/any/any 前沿 cell"]
        B2 -->|否| B4
        B3 --> B4{"seedFirstIntent?"}
        B4 -->|是| B5["seedFirstIntent<br/>写 1 条 open 意图(免等首轮)"]
        B4 -->|否| B6
        B5 --> B6["admitTask('bootstrap')<br/>并发准入"]
    end

    subgraph ADMIT["④ 并发准入与调度（Scheduler 5s tick）"]
        A1["admitTaskWhen<br/>concMu 锁"] --> A2{"并发槽有空位?"}
        A2 -->|否| A3["持久化 FIFO 队列 queued"]
        A2 -->|是| A4["startTaskEngine"]
        S1["Scheduler.Run<br/>scheduler.go"] --> S2["resumeLLMPausedTasks<br/>熔断 TTL 恢复"]
        S2 --> S3["reconcileConcurrency<br/>补位启动排队任务"]
        S3 --> S4["reconcileTaskWorkers<br/>校准 worker 数"]
        S4 --> S5["scanGoalTaskMilestones<br/>injectPendingGoalEvents"]
        S5 --> S6["step: 触发器扫描"]
        S3 --> A4
    end

    subgraph G0["⑤ 第 0 轮目标拆解（goals 角色·一次性）"]
        G1["emitActivity '第0轮目标拆解'"] --> G2["createGoals<br/>goals.go"]
        G2 --> G3["goals agent 工具：<br/>set_constraints 抽约束<br/>add_task_scope 登记最小资产<br/>set_goals 提交目标节点"]
        G3 --> G4["emitActivity 逐条 goal 文本"]
        G4 --> GE["engine.Run"]
    end

    subgraph ENGINE["⑥ 引擎启动 Engine.Run（engine.go）"]
        E0["MarkTaskRunning<br/>created → running"] --> E1["启动 plannerLoop + N×workerLoop"]
        E1 --> E2["startDeadlineCoordinator<br/>任务级超时定时器"]
        E2 --> E3{"HasActiveIntent?"}
        E3 -->|否| E4["t.Notify 触发首轮规划"]
        E3 -->|是(种子意图)| E5["worker 直接领种子意图"]
    end

    subgraph PLANNER["⑦ 规划闭环 plannerLoop（engine.go）"]
        P0{"唤醒源"} -->|edge 边沿| P1["debounce 800ms 合并"]
        P0 -->|heartbeat 心跳(默认600s)| P1
        P0 -->|watchdog 停滞| P1
        P1 --> P2{"守卫：暂停/熔断/删除/终态/收尾?"}
        P2 -->|命中| P3["丢弃本轮"]
        P2 -->|通过| P4{"预算 OverAny?"}
        P4 -->|是| P5["落 timeout + cancelExec(预算)"]
        P4 -->|否| P6["planner.Plan<br/>planner.go"]
        P6 --> P7["读路线/查资产/判目标<br/>graph_overview + todolist"]
        P7 --> P8["产出 0..N intent 入 frontier<br/>prove_goal / add_intent / steer / kill"]
        P8 --> P9{"met 判定"}
    end

    subgraph WORKER["⑧ 执行闭环 workerLoop（engine.go）"]
        W0["claimNext CAS 领 open 意图<br/>open→running"] --> W1["runIntent 注入 hooks：<br/>corr关联号/预算/execMode<br/>阶段/授权窗/拦截"]
        W1 --> W2["worker.Execute<br/>真实工具执行"]
        W2 --> W3["Bash 经 startJob 唯一收口<br/>self-target 自保护拦截"]
        W3 --> W4["写回：<br/>record_fact / insert_assets<br/>/ report_finding"]
        W4 --> W5["意图终态落库"]
        W5 --> W6["t.Notify 唤醒 planner"]
    end

    subgraph GOALJUDGE["⑨ 目标判定（收官闸门）"]
        J1["prove_goal(goal_id,evidence_id)<br/>tools_graph.go"] --> J2{"evidence verification=verified?"}
        J2 -->|unverified/untestable| J3["拒收：先补 proof 流量<br/>或机械复核升 verified"]
        J2 -->|verified| J4["Link RelProves + SetNodeState(goal,'met')"]
        J4 --> J5{"全部 goal 均 met?"}
        J5 -->|是| J6["t.GoalMet=true<br/>自动判定任务完成"]
        J5 -->|否| J7["继续推进"]
        J8["goal_met 全局收官<br/>收官研判：open目标需量化达标信号"] --> J9{"覆盖缺口?<br/>未测资产/未闭环高危"}
        J9 -->|有且未超3波| J10["打回续杯：planner 追加意图"]
        J9 -->|无/超限| J6
        J11["applyConvergenceGate<br/>coverage模式：frontier 收敛强制 met"]
    end

    subgraph FINDING["⑩ finding 落库（证据闸门 finding_traffic.go）"]
        F0["report_finding<br/>evidence ≥16字<br/>intent_id 须活动态"] --> F1["FindingRecorder.Record<br/>(host 注入, agent 不自造)"]
        F1 --> F2["RecordFindingTx 单事务：<br/>建 finding 探索节点+RelYields边<br/>+findings行+幂等去重"]
        F2 --> F3["同事务盲插 notification_events<br/>(漏洞落库⇄推送任务原子一致)"]
        F3 --> F4["notifyFinding(intent,summary)<br/>当场唤醒 planner"]
        F4 --> F5["belief Upsert confirmed<br/>frontier cell 升最高置信"]
    end

    subgraph RECEIPT["⑪ 收益回执（三条线）"]
        subgraph R1["A. 通知推送回执"]
            N1["Notifier.Run tick<br/>notifier.go"] --> N2["FanOutPendingEvents<br/>按启用渠道+filter展开delivery"]
            N2 --> N3["令牌桶限流 rate_per_min"]
            N3 --> N4["ClaimRealtime/DigestBatch<br/>租约领取 pending→sending"]
            N4 --> N5["renderSingle/Batch + channel.Send<br/>6渠道:钉钉/企微/飞书/TG/邮件/Webhook"]
            N5 --> N6["MarkDeliveriesSent → sent"]
            N5 --> N7["失败：Reschedule 退避 / Fail<br/>MaxNotifyAttempts=3"]
        end
        subgraph R2["B. 后渗透外带回执"]
            X1["postex_cmd/loot 执行"] --> X2["sha256_before/after + receipt_hash"]
            X2 --> X3["CreatePostexLoot 落库"]
            X3 --> X4["exfil_receipt 工件<br/>供 finding 绑定升 verified"]
        end
        subgraph R3["C. 活动流/SSE + 触发器回执"]
            AC["emitActivity 单点<br/>PG appendActivity + SSE Broadcaster<br/>工具use/result配对"] 
            TR["Scheduler 触发器<br/>finding/goal/timeout/create/tool_call<br/>→ StartTriggeredRun(自定义agent会话)"]
        end
    end

    subgraph END["⑫ 结束态与收官"]
        Z1{"终态判定"}
        Z1 -->|全部目标met / goalless前沿抽干| Z2["done（completed）"]
        Z1 -->|超时终局planner判met| Z2
        Z1 -->|超时/预算耗尽未达标| Z3["timeout"]
        Z1 -->|永久LLM故障/不可恢复| Z4["failed"]
        Z2 --> Z5["cancelExec 取消在跑worker<br/>意图归 stopped"]
        Z3 --> Z5
        Z4 --> Z5
        Z5 --> Z6["task_archives 归档<br/>+ 通知事件/报告导出"]
    end

    %% ===== 主链路连接 =====
    C6 --> B1
    B6 --> A1
    A4 --> G1
    G4 --> GE
    E4 --> P0
    E5 --> W0
    P8 -->|派意图| W0
    P9 -->|met=true| Z1
    P9 -->|未收官| P0
    W6 --> P0
    W5 -->|finding 写回| F0
    P8 -->|prove_goal| J1
    J3 --> P8
    J6 --> P9
    J7 --> P8
    J10 --> P8
    J11 --> P9
    F4 --> J2
    F3 --> N1
    F5 --> J11
    N6 --> Z6
    X4 --> J2
    AC -.贯穿全程.-> WEB
    TR -.事件驱动.-> P0
    S6 -.匹配触发器.-> TR
    E2 -->|到达 timeout| Z1
```

## 二、角色与工具面（四角色协作）

| 角色 | 定义 | 触发方式 | 核心工具 | 写回对象 |
| :--- | :--- | :--- | :--- | :--- |
| `goals` | `pkg/agent/goals.go` | 第 0 轮一次性 | `set_constraints` / `add_task_scope` / `set_goals` | goal 节点 |
| `planner` | `pkg/agent/planner.go` | 图变化/心跳/watchdog | `add_intent` / `prove_goal` / `goal_met` / `kill_work` / `steer_work` | intent / goal 状态 |
| `worker ×N` | `pkg/agent/worker.go` | CAS 领单 | Bash / http_request / `record_fact` / `insert_assets` / `report_finding` | fact / finding 节点 |
| `mainagent` | `pkg/agent/mainagent.go` | 人在环路对话 | `add_intent` / `set_goals` / `/btw`旁路 | hint / 高优意图 / 新目标 |

## 三、状态机速查

- **任务状态**：`created → running → {done | timeout | failed}`，可被 `paused / queued`，终态可 `revive`（set_goals 新增目标拉回 running）。
- **意图状态**：`open → running → {done | exhausted | blocked | stopped | paused}`；`exhausted`=撞步数/超时上限，`blocked`=出错，`stopped`=被 kill 或任务已完成。
- **finding 验证等级**：`unverified`（仅自述）→ `verified`（绑 proof 流量/独立复核）→ `untestable`（复核受阻，非证伪）；只有 verified 可 `prove_goal`。
- **投递状态**：`pending → sending → {sent | failed | skipped}`，租约过期从 sending 自愈重领，最多 3 次尝试。

## 四、关键数值（源码常量）

| 项 | 值 | 位置 |
| :--- | :--- | :--- |
| planner 图变化 debounce | 800ms | `engine.go` |
| planner 心跳下限/默认 | 600s（10min） | `engine.go` |
| Scheduler tick | 5s | `scheduler.go` |
| Notifier tick | 常量 `notifyTick` | `notifier.go` |
| report_finding 证据下限 | 16 字（runes） | `tools_graph.go` |
| 投递最大尝试 | 3 次 | `notification_delivery.go` |
| 汇总批次上限 | 500 条 | `notification_delivery.go` |
| 覆盖缺口续杯波次上限 | 3 波 | `tools_graph.go` |
| worker 数范围 | 0..32（0=按默认） | `manager.go` ResizeWorkers |
