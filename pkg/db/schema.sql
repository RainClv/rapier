-- RAPIER PostgreSQL schema (单一数据源)
-- 幂等：可重复执行（IF NOT EXISTS / OR REPLACE / DROP TRIGGER IF EXISTS）。

-- =====================================================================
-- 0. 通用：updated_at 触发器
-- =====================================================================
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS trigger AS $$
BEGIN NEW.updated_at = now(); RETURN NEW; END;
$$ LANGUAGE plpgsql;

-- 安全的 text→inet 转换：非法值返回 NULL 而不是抛 22P02。assets.ip 是自由文本
-- (Agent / 资产 API 可能写进主机名)，裸转 a.ip::inet 会让单独一行脏数据把整条
-- 企业归属重算语句打挂。调用方用 try_inet(...) IS NULL 找出这些行并告警。
-- 不用 pg_input_is_valid 是因为那要 PG16+，这里要兼容更老的存量库。
CREATE OR REPLACE FUNCTION try_inet(value text) RETURNS inet AS $$
BEGIN
    RETURN value::inet;
EXCEPTION WHEN others THEN
    RETURN NULL;
END;
$$ LANGUAGE plpgsql IMMUTABLE STRICT;

-- =====================================================================
-- A. 资产层：companies / assets / company_scope
-- =====================================================================

CREATE TABLE IF NOT EXISTS companies (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    nkey       TEXT NOT NULL UNIQUE,
    logo       TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_companies_nkey ON companies(nkey);
DROP TRIGGER IF EXISTS trg_companies_upd ON companies;
CREATE TRIGGER trg_companies_upd BEFORE UPDATE ON companies
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS assets (
    id              BIGSERIAL PRIMARY KEY,
    type            TEXT NOT NULL CHECK (type IN (
                        'root_domain','ip','subdomain','app','service','endpoint'
                    )),
    company_id      BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    -- explicit: caller/user selected the company; scope: derived from company_scope.
    -- Existing installations are conservatively migrated as explicit so a scope
    -- rebuild can never erase a historical manual association.
    company_source  TEXT NOT NULL DEFAULT 'explicit'
                    CHECK (company_source IN ('explicit','scope')),
    task_ids        BIGINT[] NOT NULL DEFAULT '{}',
    domain          TEXT,
    root_domain     TEXT,
    ip              TEXT,
    c_segment       CIDR,
    port            INTEGER CHECK (port BETWEEN 1 AND 65535),
    icp             TEXT,
    bound_domains   TEXT[]  NOT NULL DEFAULT '{}',
    open_ports      JSONB[] NOT NULL DEFAULT '{}',
    record_type     TEXT,
    record_value    TEXT[],
    bundle_id       TEXT,
    app_name        TEXT,
    category        TEXT,
    app_description TEXT,
    app_icp         TEXT,
    url             TEXT,
    service_type    TEXT CHECK (service_type IN ('http','other')),
    service_name    TEXT,
    favicon_mmh3    TEXT,
    status_code     INTEGER,
    content_length  BIGINT,
    page_title      TEXT,
    technologies    TEXT[]  NOT NULL DEFAULT '{}',
    auth            JSONB[] NOT NULL DEFAULT '{}',
    method          TEXT,
    params          JSONB[] NOT NULL DEFAULT '{}',
    extra           JSONB   NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_root_domain  ON assets(domain) WHERE type = 'root_domain';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_ip           ON assets(ip)     WHERE type = 'ip';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_subdomain    ON assets(domain, COALESCE(record_type,'')) WHERE type = 'subdomain';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_app_bundle   ON assets(bundle_id) WHERE type = 'app' AND bundle_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_app_name     ON assets(app_name)  WHERE type = 'app' AND bundle_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_service_http ON assets(url) WHERE type = 'service' AND service_type = 'http';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_service_other
    ON assets(COALESCE(domain,''), COALESCE(ip,''), port, service_name) WHERE type = 'service' AND service_type = 'other';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_endpoint     ON assets(url, method) WHERE type = 'endpoint';
CREATE INDEX IF NOT EXISTS idx_av2_company      ON assets(company_id)       WHERE company_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_company_type ON assets(company_id, type) WHERE company_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_task_ids     ON assets USING GIN(task_ids);
CREATE INDEX IF NOT EXISTS idx_av2_domain       ON assets(domain)      WHERE domain IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_root_domain  ON assets(root_domain) WHERE root_domain IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_ip           ON assets(ip)          WHERE ip IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_c_segment    ON assets USING GIST(c_segment inet_ops) WHERE c_segment IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_technologies ON assets USING GIN(technologies) WHERE type = 'service';
CREATE INDEX IF NOT EXISTS idx_av2_bound_domains ON assets USING GIN(bound_domains) WHERE type = 'ip';
CREATE INDEX IF NOT EXISTS idx_av2_open_ports   ON assets USING GIN(open_ports)    WHERE type = 'ip';
CREATE INDEX IF NOT EXISTS idx_av2_last_seen    ON assets(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_av2_type_seen    ON assets(type, last_seen DESC);
ALTER TABLE assets ADD COLUMN IF NOT EXISTS company_source TEXT;
UPDATE assets SET company_source = 'explicit' WHERE company_source IS NULL;
ALTER TABLE assets ALTER COLUMN company_source SET DEFAULT 'explicit';
ALTER TABLE assets ALTER COLUMN company_source SET NOT NULL;
ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_company_source_check;
ALTER TABLE assets ADD CONSTRAINT assets_company_source_check
    CHECK (company_source IN ('explicit','scope'));
-- P15-1：蜜罐疑似红旗计数（命中的独立判据数，不是概率分），0=未命中。
ALTER TABLE assets ADD COLUMN IF NOT EXISTS honeypot_score INTEGER NOT NULL DEFAULT 0;
ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_honeypot_score_check;
ALTER TABLE assets ADD CONSTRAINT assets_honeypot_score_check
    CHECK (honeypot_score BETWEEN 0 AND 5);
DROP TRIGGER IF EXISTS trg_av2_upd ON assets;
CREATE TRIGGER trg_av2_upd BEFORE UPDATE ON assets
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS company_scope (
    id         BIGSERIAL PRIMARY KEY,
    company_id BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('domain','ip','cidr','icp','keyword')),
    domain     TEXT,
    net        CIDR,
    value      TEXT,
    raw        TEXT NOT NULL,
    reason     TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_sv2_domain UNIQUE (company_id, domain),
    CONSTRAINT uq_sv2_net    UNIQUE (company_id, net),
    CONSTRAINT ck_company_scope_payload CHECK (
        (kind = 'domain' AND domain IS NOT NULL AND net IS NULL AND value IS NULL)
        OR (kind IN ('ip','cidr') AND domain IS NULL AND net IS NOT NULL AND value IS NULL)
        OR (kind IN ('icp','keyword') AND domain IS NULL AND net IS NULL AND value IS NOT NULL)
    )
);
-- Existing installations need the new text payload and expanded kind check.
ALTER TABLE company_scope ADD COLUMN IF NOT EXISTS value TEXT;
ALTER TABLE company_scope DROP CONSTRAINT IF EXISTS company_scope_kind_check;
ALTER TABLE company_scope ADD CONSTRAINT company_scope_kind_check
    CHECK (kind IN ('domain','ip','cidr','icp','keyword'));
ALTER TABLE company_scope DROP CONSTRAINT IF EXISTS ck_company_scope_payload;
ALTER TABLE company_scope ADD CONSTRAINT ck_company_scope_payload CHECK (
    (kind = 'domain' AND domain IS NOT NULL AND net IS NULL AND value IS NULL)
    OR (kind IN ('ip','cidr') AND domain IS NULL AND net IS NOT NULL AND value IS NULL)
    OR (kind IN ('icp','keyword') AND domain IS NULL AND net IS NULL AND value IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_sv2_domain  ON company_scope(domain)   WHERE kind = 'domain';
CREATE INDEX IF NOT EXISTS idx_sv2_net     ON company_scope USING GIST(net inet_ops) WHERE kind IN ('ip','cidr');
CREATE UNIQUE INDEX IF NOT EXISTS uq_sv2_value ON company_scope(company_id, kind, value) WHERE kind IN ('icp','keyword');
CREATE INDEX IF NOT EXISTS idx_sv2_icp ON company_scope(value) WHERE kind = 'icp';
CREATE INDEX IF NOT EXISTS idx_sv2_company ON company_scope(company_id);

-- =====================================================================
-- B. 推理探索层
-- =====================================================================
CREATE TABLE IF NOT EXISTS explorations (
    id          BIGSERIAL PRIMARY KEY,
    description TEXT,
    goal        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open','achieved','failed')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- cold-digest (§2.3): per-task planner round counter — bumped once each time the
-- planner wakes and processes a round. Drives the ≥R cold-node debounce (measured in
-- this exploration's own rounds, not global node ids or wall-clock).
ALTER TABLE explorations ADD COLUMN IF NOT EXISTS round_no BIGINT NOT NULL DEFAULT 0;
DROP TRIGGER IF EXISTS trg_exp_upd ON explorations;
CREATE TRIGGER trg_exp_upd BEFORE UPDATE ON explorations
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS exploration_nodes (
    id             BIGSERIAL PRIMARY KEY,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL,
    payload        JSONB NOT NULL DEFAULT '{}',
    priority       INT  NOT NULL DEFAULT 0,
    state          TEXT NOT NULL DEFAULT 'open',
    origin         TEXT,
    owner          TEXT,
    blocked_reason TEXT,
    delete_reason  TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at   TIMESTAMPTZ,
    CONSTRAINT ck_node_kind CHECK (kind IN ('begin','goal','intent','fact','finding','hint','digest')),
    CONSTRAINT ck_node_state CHECK (
        (kind='begin'   AND state IN ('open')) OR
        (kind='intent'  AND state IN ('open','running','paused','done','blocked','exhausted','stopped','deleted')) OR
        (kind='goal'    AND state IN ('open','met','abandoned')) OR
        (kind='fact'    AND state IN ('confirmed','candidate','dismissed','origin')) OR
        (kind='finding' AND state IN ('confirmed','dismissed')) OR
        (kind='hint'    AND state IN ('active','consumed')) OR
        (kind='digest'  AND state IN ('active','superseded'))
    )
);
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS blocked_reason TEXT;
-- dedupe_key 让写回具备幂等性：同一探索内相同 key 只保留一条节点，供崩溃重跑/
-- 同 provider 重试时复用已有结论，而不是追加重复事实或漏洞。
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS dedupe_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_exploration_nodes_dedupe
    ON exploration_nodes(exploration_id, dedupe_key) WHERE dedupe_key IS NOT NULL;
-- 意图假删除(soft delete):state='deleted' 时,delete_reason 记用户填写的删除原因。
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS delete_reason TEXT;
-- cold-digest (§2.3/§5.3): content_version bumps on any change that could alter a
-- digest body (summary/state/confidence); cold_since_round stamps the planner round
-- a node most recently went from "has a live downstream branch" to none (NULL = hot).
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS content_version  INT    NOT NULL DEFAULT 0;
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS cold_since_round BIGINT;
-- ck_node_kind: existing installs predate the 'digest' kind — recreate to allow it.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid='exploration_nodes'::regclass
          AND conname='ck_node_kind'
          AND pg_get_constraintdef(oid) NOT LIKE '%digest%'
    ) THEN
        ALTER TABLE exploration_nodes DROP CONSTRAINT ck_node_kind;
        ALTER TABLE exploration_nodes ADD CONSTRAINT ck_node_kind
            CHECK (kind IN ('begin','goal','intent','fact','finding','hint','digest'));
    END IF;
END $$;
-- ck_node_state: recreate when it lacks the 'paused' (older), 'superseded' (digest rev),
-- 'deleted' (intent soft-delete rev), or 'candidate' (fact trust rev) branches.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid='exploration_nodes'::regclass
          AND conname='ck_node_state'
          AND (pg_get_constraintdef(oid) NOT LIKE '%paused%'
               OR pg_get_constraintdef(oid) NOT LIKE '%superseded%'
               OR pg_get_constraintdef(oid) NOT LIKE '%deleted%'
               OR pg_get_constraintdef(oid) NOT LIKE '%candidate%')
    ) THEN
        ALTER TABLE exploration_nodes DROP CONSTRAINT ck_node_state;
        ALTER TABLE exploration_nodes ADD CONSTRAINT ck_node_state CHECK (
            (kind='begin'   AND state IN ('open')) OR
            (kind='intent'  AND state IN ('open','running','paused','done','blocked','exhausted','stopped','deleted')) OR
            (kind='goal'    AND state IN ('open','met','abandoned')) OR
            (kind='fact'    AND state IN ('confirmed','candidate','dismissed','origin')) OR
            (kind='finding' AND state IN ('confirmed','dismissed')) OR
            (kind='hint'    AND state IN ('active','consumed')) OR
            (kind='digest'  AND state IN ('active','superseded'))
        );
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_expnodes_part     ON exploration_nodes(exploration_id, kind);
CREATE INDEX IF NOT EXISTS idx_expnodes_frontier ON exploration_nodes(exploration_id, priority DESC)
    WHERE kind='intent' AND state='open';
DROP TRIGGER IF EXISTS trg_expnodes_upd ON exploration_nodes;
CREATE TRIGGER trg_expnodes_upd BEFORE UPDATE ON exploration_nodes
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS exploration_edges (
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    src_id         BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    dst_id         BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    rel            TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (exploration_id, src_id, rel, dst_id),
    CONSTRAINT ck_edge_noself CHECK (src_id <> dst_id),
    CONSTRAINT ck_edge_rel CHECK (rel IN ('spawns','derived_from','yields','proves','covers'))
);
CREATE INDEX IF NOT EXISTS idx_expedges_src ON exploration_edges(src_id, rel);
CREATE INDEX IF NOT EXISTS idx_expedges_dst ON exploration_edges(dst_id, rel);
-- cold-digest (§1): the 'covers' relation (digest→member) postdates shipped installs,
-- whose rel CHECK is an inline auto-named constraint. Find and recreate it as ck_edge_rel.
DO $$
DECLARE cname text;
BEGIN
    SELECT conname INTO cname FROM pg_constraint
     WHERE conrelid='exploration_edges'::regclass AND contype='c'
       AND pg_get_constraintdef(oid) LIKE '%rel%'
       AND pg_get_constraintdef(oid) NOT LIKE '%covers%';
    IF cname IS NOT NULL THEN
        EXECUTE 'ALTER TABLE exploration_edges DROP CONSTRAINT '||quote_ident(cname);
        ALTER TABLE exploration_edges ADD CONSTRAINT ck_edge_rel
            CHECK (rel IN ('spawns','derived_from','yields','proves','covers'));
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS exploration_anchors (
    node_id   BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    asset_id  BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_anchor_asset ON exploration_anchors(asset_id);

-- task_constraints: operator-authored operation constraints (allow/deny) for a task.
-- Extracted by the goals decomposer at round 0 (from goal/description), editable at
-- runtime by the main agent + 总览「约束管理」. Injected into the planner/worker system
-- prompt each round (config-gated) to keep exploration within the operator's boundary.
CREATE TABLE IF NOT EXISTS task_constraints (
    id             BIGSERIAL PRIMARY KEY,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL CHECK (kind IN ('allow','deny')),
    text           TEXT NOT NULL,
    origin         TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_constraints_exp ON task_constraints(exploration_id);

CREATE TABLE IF NOT EXISTS activity (
    id                 BIGSERIAL PRIMARY KEY,
    exploration_id     BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    node_id            BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    worker             TEXT,
    kind               TEXT,
    tool               TEXT,
    tool_use_id        TEXT,
    is_error           BOOLEAN NOT NULL DEFAULT false,
    summary            TEXT,
    detail             TEXT,
    metadata           JSONB NOT NULL DEFAULT '{}',
    input_tokens       INTEGER,
    output_tokens      INTEGER,
    cache_read_tokens  INTEGER,
    cache_write_tokens INTEGER,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE activity ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}';
-- main_seg segments the main-agent session into resettable conversations: a new
-- main session bumps the segment so its transcript + activity start clean while the
-- task's graph/assets/goal are untouched. NULL == legacy rows == segment 0 (the
-- original session). Only worker='mainagent' rows carry it.
ALTER TABLE activity ADD COLUMN IF NOT EXISTS main_seg INTEGER;
CREATE INDEX IF NOT EXISTS idx_act_node  ON activity(exploration_id, node_id, id);
CREATE INDEX IF NOT EXISTS idx_act_since ON activity(exploration_id, id);
CREATE INDEX IF NOT EXISTS idx_act_tool_call ON activity(exploration_id, tool_use_id, id)
  WHERE kind IN ('tool_use', 'tool_result');
-- Main/Plan history pages filter by worker (both carry NULL node_id, so idx_act_node
-- can't distinguish them); this covers reverse pagination of those sessions.
CREATE INDEX IF NOT EXISTS idx_act_worker ON activity(exploration_id, worker, id);
-- Main-session pages filter by segment on top of worker='mainagent'; this partial
-- index covers reverse pagination within one segment.
CREATE INDEX IF NOT EXISTS idx_act_main_seg ON activity(exploration_id, main_seg, id)
    WHERE worker='mainagent';
-- Task-list polls aggregate result usage and find the latest event repeatedly.
-- Cover the token columns for index-only aggregation and the timestamp order for
-- per-exploration latest-activity lookups.
CREATE INDEX IF NOT EXISTS idx_act_result_usage ON activity(exploration_id)
    INCLUDE (input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
    WHERE kind='result';
CREATE INDEX IF NOT EXISTS idx_act_latest ON activity(exploration_id, created_at DESC);

-- main_sessions records the resettable main-agent conversation segments of a task.
-- Segment 0 (the original session) is implicit and never stored; this table holds
-- only the extra segments created by "新建会话" (seq >= 1). The current segment is
-- MAX(seq) or 0. Each segment gets its own transcript file + activity slice; the
-- task's exploration graph/assets/goal are shared and never reset.
CREATE TABLE IF NOT EXISTS main_sessions (
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    seq            INTEGER NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (exploration_id, seq)
);

-- =====================================================================
-- C. LLM profiles
-- =====================================================================
CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 已移除的「全局紧急熔断 · 动作预算」遗留设置键：代码已零引用，启动时幂等清理。
DELETE FROM settings WHERE key IN (
    'kill_switch_enabled', 'kill_switch_reason', 'kill_switch_tripped',
    'blast_high_risk_calls', 'blast_outbound_requests', 'blast_outbound_seconds',
    'blast_high_risk_calls_used', 'blast_outbound_requests_used', 'blast_window_start'
);

CREATE TABLE IF NOT EXISTS llm_profiles (
    id               BIGSERIAL PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,
    format           TEXT NOT NULL CHECK (format IN ('openai','anthropic','openai-responses','gemini')),
    base_url         TEXT,
    proxy            TEXT,
    model            TEXT NOT NULL,
    api_key          TEXT,
    api_key_hint     TEXT,
    rate_per_second  DOUBLE PRECISION NOT NULL DEFAULT 0,
    rate_per_minute  DOUBLE PRECISION NOT NULL DEFAULT 0,
    context_window_k INTEGER NOT NULL DEFAULT 0,
    -- 思考参数拆成两个独立字段：thinking_type=思考开关(''/disabled/enabled)，
    -- reasoning_effort=思考强度(''/low/medium/high/xhigh/max)，互不牵连。
    reasoning_effort TEXT NOT NULL DEFAULT '',
    thinking_type    TEXT NOT NULL DEFAULT '',
    is_default       BOOLEAN NOT NULL DEFAULT false,
    -- 轮询(故障转移)参数，见 docs/LLM轮询设计.md：
    --   priority     顺位，越大越先被选中；激活配置(is_default)永远排链首，与本值无关。
    --   pool_exclude true=不作为故障转移目标(仍可被 agent/任务显式绑定使用)。
    priority         INTEGER NOT NULL DEFAULT 0,
    pool_exclude     BOOLEAN NOT NULL DEFAULT false,
    -- streaming=true(默认)走流式 SSE；false 走真·非流式(stream:false，一次性 JSON)。
    streaming        BOOLEAN NOT NULL DEFAULT true,
    -- 单次回复的输出上限(token)。0=不发送该字段，由服务端默认值决定——保持既有行为。
    -- 与 context_window_k(模型总容量，仅本地用于压缩阈值)是两回事：本值会随请求发出。
    max_tokens       INTEGER NOT NULL DEFAULT 0,
    -- 输出上限用哪个请求字段名，仅对 format='openai' 生效：
    --   ''                      = max_tokens(默认，兼容绝大多数网关)
    --   'max_completion_tokens' = 新字段；OpenAI 推理模型(o 系列/GPT-5)只认它，
    --                             发 max_tokens 会被 unsupported_parameter 拒绝。
    -- anthropic(max_tokens 必填)与 openai-responses(max_output_tokens)自带字段名，不受此值影响。
    max_tokens_field TEXT NOT NULL DEFAULT '',
    -- 自定义会话头：非空时每次请求带一个该名字的 HTTP 头，头值=当前运行的 session id
    -- (chat 会话/worker 意图)。用于某些按 session-id 头做提示缓存/粘性路由的网关。''=不发送。
    session_header_key TEXT NOT NULL DEFAULT '',
    -- 重试覆盖：次数 0=用全局默认/-1=关闭/>0=该值；间隔 0=用默认指数退避/>0=固定毫秒。
    -- 三组分别对应建连重试、空响应重试、同 provider 安全窗口重试，详见下方 ALTER 处注释。
    retry_connect_attempts    INTEGER NOT NULL DEFAULT 0,
    retry_connect_interval_ms INTEGER NOT NULL DEFAULT 0,
    retry_empty_attempts      INTEGER NOT NULL DEFAULT 0,
    retry_empty_interval_ms   INTEGER NOT NULL DEFAULT 0,
    retry_stream_attempts     INTEGER NOT NULL DEFAULT 0,
    retry_stream_interval_ms  INTEGER NOT NULL DEFAULT 0,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- 多激活：允许多个 is_default=true 共同组成轮询链首组。旧库的单激活唯一索引必须移除。
DROP INDEX IF EXISTS uq_llm_one_default;
CREATE INDEX IF NOT EXISTS idx_llm_default ON llm_profiles(is_default) WHERE is_default;
DROP TRIGGER IF EXISTS trg_llm_upd ON llm_profiles;
CREATE TRIGGER trg_llm_upd BEFORE UPDATE ON llm_profiles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- 轮询顺位/排除标记；补旧库。默认 0 / false = 全部配置都参与轮询。
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS priority     INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS pool_exclude BOOLEAN NOT NULL DEFAULT false;
-- 流式开关；补旧库。默认 true = 保持既有的流式行为，旧配置无感升级。
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS streaming    BOOLEAN NOT NULL DEFAULT true;
-- 放开 format 约束以容纳 openai-responses(OpenAI Responses API)与 gemini(原生 Gemini API)；补旧库。
-- 每次启动执行,幂等:先删旧 CHECK 再建含四值的新 CHECK。
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD  CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai','anthropic','openai-responses','gemini'));

-- 输出上限及其字段名；补旧库。默认 0 / '' = 不发送上限、沿用 max_tokens 字段名，
-- 旧配置行为完全不变。
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS max_tokens       INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS max_tokens_field TEXT    NOT NULL DEFAULT '';
-- 同 format：先删再建，保证每次启动幂等。
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_max_tokens_field_check;
ALTER TABLE llm_profiles ADD  CONSTRAINT llm_profiles_max_tokens_field_check
    CHECK (max_tokens_field IN ('','max_completion_tokens'));
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_max_tokens_check;
ALTER TABLE llm_profiles ADD  CONSTRAINT llm_profiles_max_tokens_check
    CHECK (max_tokens >= 0);
-- 自定义会话头名；补旧库。默认 '' = 不发送，旧配置行为不变。
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS session_header_key TEXT NOT NULL DEFAULT '';

-- 单配置的重试覆盖（见 docs/LLM重试设计.md）。三组各自一对「次数 + 固定间隔」，
-- 语义统一：次数 0=沿用全局默认、-1=关闭该层重试、>0=用该值；间隔 0=沿用该层的
-- 默认指数退避、>0=改用这个固定毫秒数。全部默认 0，所以旧库/旧配置行为不变。
--   connect = 建连重试（SDK doStream：连接重置/超时/429/5xx，流开始前）
--   empty   = 空响应重试（SDK：完成但没有任何 content block，仅 openai 格式）
--   stream  = 同 provider 安全窗口重试（本项目 task_llm：未交付输出前的断流重放）
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS retry_connect_attempts    INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS retry_connect_interval_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS retry_empty_attempts      INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS retry_empty_interval_ms   INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS retry_stream_attempts     INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS retry_stream_interval_ms  INTEGER NOT NULL DEFAULT 0;
-- 同 format：先删再建，保证每次启动幂等。次数下限 -1(关闭)，间隔不能为负。
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_retry_check;
ALTER TABLE llm_profiles ADD  CONSTRAINT llm_profiles_retry_check CHECK (
    retry_connect_attempts >= -1 AND retry_empty_attempts >= -1 AND retry_stream_attempts >= -1
    AND retry_connect_interval_ms >= 0 AND retry_empty_interval_ms >= 0 AND retry_stream_interval_ms >= 0);

-- 思考开关字段 thinking_type，从旧的单一 reasoning_effort 语义一次性拆分而来。
-- schema.sql 每次启动都执行，故迁移必须只跑一次：仅当该列尚不存在时才回填，
-- 否则每次启动都会把用户后来手动设的组合覆盖回去。旧 reasoning_effort 语义：
--   'off'                    → 显式关闭  → thinking_type='disabled'，强度清空
--   'low/medium/high/max'    → 开启+强度 → thinking_type='enabled'，强度保留
--   ''                       → 不发送    → 两者皆空(默认)
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'llm_profiles' AND column_name = 'thinking_type'
    ) THEN
        ALTER TABLE llm_profiles ADD COLUMN thinking_type TEXT NOT NULL DEFAULT '';
        UPDATE llm_profiles SET thinking_type = 'enabled'
            WHERE reasoning_effort IN ('low','medium','high','max');
        UPDATE llm_profiles SET thinking_type = 'disabled', reasoning_effort = ''
            WHERE reasoning_effort = 'off';
    END IF;
END $$;

-- LLM 轮询熔断状态：某个配置连续失败(余额不足/key 失效/限流)后进入冷却，冷却期内
-- 轮询直接跳过它。内存态为准，这里落库只为重启后不丢冷却窗口——加载时只取尚未
-- 到期的行(open_until > now)，已到期的自然回到"正常"，等下一次调用半开试探。
CREATE TABLE IF NOT EXISTS llm_profile_health (
    profile_id  BIGINT PRIMARY KEY REFERENCES llm_profiles(id) ON DELETE CASCADE,
    fails       INTEGER NOT NULL DEFAULT 0,  -- 当前连续失败次数(成功即清零)
    trips       INTEGER NOT NULL DEFAULT 0,  -- 累计熔断次数,用于冷却时间指数退避
    open_until  TIMESTAMPTZ,                 -- 冷却截止;NULL/过期 = 未熔断
    last_error  TEXT NOT NULL DEFAULT '',
    last_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =====================================================================
-- D. 任务层
-- =====================================================================
-- Global task categories are intentionally independent from task templates.
-- Deleting a category only moves its tasks back to the uncategorized bucket.
CREATE TABLE IF NOT EXISTS task_categories (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    nkey       TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_categories_name ON task_categories(name, id);
DROP TRIGGER IF EXISTS trg_task_categories_upd ON task_categories;
CREATE TRIGGER trg_task_categories_upd BEFORE UPDATE ON task_categories
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS tasks (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL DEFAULT '',
    category_id    BIGINT REFERENCES task_categories(id) ON DELETE SET NULL,
    description    TEXT NOT NULL,
    goal           TEXT NOT NULL,
    exploration_id BIGINT NOT NULL UNIQUE
                     REFERENCES explorations(id) ON DELETE RESTRICT,
    status         TEXT NOT NULL DEFAULT 'created'
                     CHECK (status IN ('created','running','paused','done','failed','timeout')),
    paused         BOOLEAN NOT NULL DEFAULT false,
    pause_reason   TEXT NOT NULL DEFAULT '',
    paused_at      TIMESTAMPTZ,
    termination_reason TEXT NOT NULL DEFAULT '',
    queued         BOOLEAN NOT NULL DEFAULT false,
    queued_at      TIMESTAMPTZ,
    queue_mode     TEXT NOT NULL DEFAULT '',
    llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,
    active_llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,
    llm_chain_revision BIGINT NOT NULL DEFAULT 0,
    company_id     BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    parent_ref     TEXT,
    timeout_seconds INTEGER NOT NULL DEFAULT 0,
    plan_heartbeat_seconds INTEGER NOT NULL DEFAULT 300,
    coverage_enabled BOOLEAN NOT NULL DEFAULT true,
    pinned_at      TIMESTAMPTZ,
    first_run_at   TIMESTAMPTZ,
    deadline_at    TIMESTAMPTZ,
    archived_at    TIMESTAMPTZ,
    deleted_at     TIMESTAMPTZ,
    completed_at   TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_tasks_alive  ON tasks(created_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status)          WHERE deleted_at IS NULL;
DROP TRIGGER IF EXISTS trg_tasks_upd ON tasks;
CREATE TRIGGER trg_tasks_upd BEFORE UPDATE ON tasks
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- planner 心跳触发间隔(秒);补旧库。默认 300s(5min)。见 docs/planner-trigger-impl-plan.md
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS plan_heartbeat_seconds INTEGER NOT NULL DEFAULT 300;
-- 并发上限挂起态;补旧库。true=因并发上限排队、等待空位自动启动。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS queued BOOLEAN NOT NULL DEFAULT false;
-- 暂停原因;补旧库。paused_by_user=用户/编排显式暂停(粘性,需显式恢复);
-- paused_by_llm_exhausted=LLM 额度或凭据耗尽时系统自动暂停,通道恢复后自动继续。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS pause_reason TEXT NOT NULL DEFAULT '';
-- paused_at 记录进入暂停的时刻；恢复时用它把暂停时长补偿进 deadline_at，
-- 避免暂停期间墙钟继续走导致一恢复就立刻 timeout。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS paused_at TIMESTAMPTZ;
-- termination_reason 记录任务进入终态的结构化原因，取值见 db.Termination* 常量。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS termination_reason TEXT NOT NULL DEFAULT '';
-- 资产覆盖度功能开关;补旧库。true(默认)=计算/展示测试覆盖度、自动累积测试范围、
-- 给 agent 开放 add_task_scope/list_untested_assets;false=全部关闭(见 task_scope.go)。
-- 存量任务默认 true 保持原行为;company 关联(task_scope kind=company)不受此开关影响。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS coverage_enabled BOOLEAN NOT NULL DEFAULT true;
-- queued_at makes admission FIFO reflect the actual enqueue order rather than the
-- task creation order. queue_mode distinguishes first bootstrap from resuming an
-- exploration that already owns goals/history.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS queued_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS queue_mode TEXT NOT NULL DEFAULT '';
-- 可选的任务名称;补旧库。空串=未命名,前端展示时回退到描述。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS category_id BIGINT REFERENCES task_categories(id) ON DELETE SET NULL;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS pinned_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS active_llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS llm_chain_revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ;
-- P17-2：任务级 worker 数覆盖。NULL / 0 = 跟随全局 settings.workers；
-- 1..32 = 该任务固定的工作单元数。上限与全局设置同口径，避免把单任务
-- 拉成几十个并发把 LLM 额度瞬间打光。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS worker_count INTEGER
    CHECK (worker_count IS NULL OR (worker_count >= 1 AND worker_count <= 32));
-- 存量库早期把该列建成了 NOT NULL（0 无法表达「继承全局」）。ADD COLUMN IF NOT
-- EXISTS 不会清理旧约束，单库环境下必须显式 DROP NOT NULL 才能创建未覆盖的任务。
ALTER TABLE tasks ALTER COLUMN worker_count DROP NOT NULL;
-- 任务级执行权限档位。存量任务默认 full，保持升级前的工具面不变。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS exec_mode TEXT NOT NULL DEFAULT 'full'
    CHECK (exec_mode IN ('safe', 'scan', 'active', 'full'));
CREATE INDEX IF NOT EXISTS idx_tasks_category ON tasks(category_id, created_at DESC)
    WHERE deleted_at IS NULL AND category_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_pinned ON tasks(pinned_at DESC)
    WHERE deleted_at IS NULL AND pinned_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_archived ON tasks(archived_at DESC)
    WHERE archived_at IS NOT NULL;

-- Cold task archives retain only compact metadata in PostgreSQL. The complete
-- task payload lives in a versioned .tar.zst package under data/archives/tasks.
-- task_id stays unique so an operation can be retried safely after a restart.
CREATE TABLE IF NOT EXISTS task_archives (
    id                         BIGSERIAL PRIMARY KEY,
    task_id                    BIGINT NOT NULL UNIQUE REFERENCES tasks(id) ON DELETE CASCADE,
    state                      TEXT NOT NULL DEFAULT 'archive_queued' CHECK (state IN (
                                   'archive_queued','archiving','archive_failed','ready',
                                   'restore_queued','restoring','restore_failed',
                                   'delete_queued','deleting','delete_failed'
                               )),
    phase                      TEXT NOT NULL DEFAULT 'queued',
    progress                   INTEGER NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
    error                      TEXT NOT NULL DEFAULT '',
    warnings                   JSONB NOT NULL DEFAULT '[]',
    format_version             INTEGER NOT NULL DEFAULT 2,
    archive_path               TEXT NOT NULL DEFAULT '',
    sha256                     TEXT NOT NULL DEFAULT '',
    original_size              BIGINT NOT NULL DEFAULT 0,
    compressed_size            BIGINT NOT NULL DEFAULT 0,
    task_name                  TEXT NOT NULL DEFAULT '',
    task_description           TEXT NOT NULL DEFAULT '',
    task_goal                  TEXT NOT NULL DEFAULT '',
    original_status            TEXT NOT NULL DEFAULT '',
    category_id_snapshot       BIGINT,
    category_name_snapshot     TEXT NOT NULL DEFAULT '',
    source_task_ids            BIGINT[] NOT NULL DEFAULT '{}',
    remaining_timeout_seconds  BIGINT NOT NULL DEFAULT 0,
    data_counts                JSONB NOT NULL DEFAULT '{}',
    aggregate_stats            JSONB NOT NULL DEFAULT '{}',
    archived_at                TIMESTAMPTZ,
    requested_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE task_archives ALTER COLUMN format_version SET DEFAULT 2;
CREATE INDEX IF NOT EXISTS idx_task_archives_state ON task_archives(state, requested_at, id);
CREATE INDEX IF NOT EXISTS idx_task_archives_archived ON task_archives(archived_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_task_archives_sources ON task_archives USING GIN(source_task_ids);
DROP TRIGGER IF EXISTS trg_task_archives_upd ON task_archives;
CREATE TRIGGER trg_task_archives_upd BEFORE UPDATE ON task_archives
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Reusable task description/goal presets. nkey is the normalized, case-insensitive
-- identity used to reject visually equivalent duplicate names.
CREATE TABLE IF NOT EXISTS task_templates (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    nkey        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL,
    goal        TEXT NOT NULL,
    -- 预设的任务分类；分类删除时置空（与 tasks.category_id 一致，不阻断）。
    category_id     BIGINT REFERENCES task_categories(id) ON DELETE SET NULL,
    -- 预设的任务级拦截/允许规则快照(AssetInterceptRuleInput 数组)；应用模板时灌进新任务。
    intercept_rules JSONB NOT NULL DEFAULT '[]',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- 补旧库(已发版,加列带 IF NOT EXISTS)。
ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS category_id BIGINT REFERENCES task_categories(id) ON DELETE SET NULL;
ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS intercept_rules JSONB NOT NULL DEFAULT '[]';
CREATE INDEX IF NOT EXISTS idx_task_templates_updated ON task_templates(updated_at DESC, id DESC);
DROP TRIGGER IF EXISTS trg_task_templates_upd ON task_templates;
CREATE TRIGGER trg_task_templates_upd BEFORE UPDATE ON task_templates
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Direct, read-only task context inheritance. Relations are intentionally not
-- recursive: a task sees only the source tasks explicitly chosen at creation.
CREATE TABLE IF NOT EXISTS task_relations (
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    source_task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, source_task_id),
    CONSTRAINT ck_task_relation_not_self CHECK (task_id <> source_task_id)
);
CREATE INDEX IF NOT EXISTS idx_task_relations_source ON task_relations(source_task_id);

-- Task/asset provenance supplements the legacy assets.task_ids association. The
-- array remains the compatibility source for existing query and cleanup paths;
-- this relation records how each association was obtained for operator review.
CREATE TABLE IF NOT EXISTS task_asset_links (
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    asset_id       BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    source         TEXT NOT NULL DEFAULT 'system',
    source_summary TEXT NOT NULL DEFAULT '',
    source_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_task_asset_links_asset ON task_asset_links(asset_id, task_id);
CREATE INDEX IF NOT EXISTS idx_task_asset_links_node ON task_asset_links(source_node_id)
    WHERE source_node_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_task_asset_links_upd ON task_asset_links;
CREATE TRIGGER trg_task_asset_links_upd BEFORE UPDATE ON task_asset_links
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Keep provenance rows synchronized when existing asset upsert paths append or
-- remove task ids. Detailed callers overwrite the generic source after upsert.
CREATE OR REPLACE FUNCTION sync_task_asset_links() RETURNS trigger AS $$
BEGIN
    INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
    SELECT task.id, NEW.id, 'system', '任务执行期间自动关联'
    FROM unnest(NEW.task_ids) AS requested(task_id)
    JOIN tasks task ON task.id=requested.task_id AND task.deleted_at IS NULL
    ON CONFLICT (task_id, asset_id) DO NOTHING;

    DELETE FROM task_asset_links link
    WHERE link.asset_id=NEW.id
      AND NOT (link.task_id=ANY(NEW.task_ids));
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_assets_task_links ON assets;
CREATE TRIGGER trg_assets_task_links AFTER INSERT OR UPDATE OF task_ids ON assets
    FOR EACH ROW EXECUTE FUNCTION sync_task_asset_links();

-- Existing installations receive an auditable legacy source without rewriting
-- task_ids. Ignore stale array ids that no longer resolve to a live task.
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT task.id, asset.id, 'legacy', '由历史任务资产关联迁移'
FROM assets asset
CROSS JOIN LATERAL unnest(asset.task_ids) AS requested(task_id)
JOIN tasks task ON task.id=requested.task_id AND task.deleted_at IS NULL
ON CONFLICT (task_id, asset_id) DO NOTHING;

-- Ordered task-level LLM failover chain. A quota-exhausted entry is skipped
-- until the user saves/resets the chain, which clears all failure state.
CREATE TABLE IF NOT EXISTS task_llm_profiles (
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    profile_id       BIGINT NOT NULL REFERENCES llm_profiles(id) ON DELETE CASCADE,
    position         INTEGER NOT NULL CHECK (position >= 0),
    status           TEXT NOT NULL DEFAULT 'ready'
                       CHECK (status IN ('ready','quota_exhausted')),
    last_error       TEXT,
    exhausted_at     TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, profile_id),
    UNIQUE (task_id, position)
);
CREATE INDEX IF NOT EXISTS idx_task_llm_profiles_order ON task_llm_profiles(task_id, position);
CREATE INDEX IF NOT EXISTS idx_task_llm_profiles_profile ON task_llm_profiles(profile_id, task_id);
CREATE INDEX IF NOT EXISTS idx_tasks_llm_profile ON tasks(llm_profile_id) WHERE llm_profile_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_active_llm_profile ON tasks(active_llm_profile_id) WHERE active_llm_profile_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_task_llm_profiles_upd ON task_llm_profiles;
CREATE TRIGGER trg_task_llm_profiles_upd BEFORE UPDATE ON task_llm_profiles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- One-time-compatible backfill: old pinned tasks become one-entry chains. A user
-- can still clear the chain later because the update path also clears the legacy
-- llm_profile_id column, preventing this block from re-adding it on restart.
INSERT INTO task_llm_profiles(task_id, profile_id, position)
SELECT t.id, t.llm_profile_id, 0
FROM tasks t
WHERE t.llm_profile_id IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM task_llm_profiles x WHERE x.task_id=t.id)
ON CONFLICT DO NOTHING;
UPDATE tasks t
SET active_llm_profile_id = t.llm_profile_id
WHERE t.active_llm_profile_id IS NULL
  AND t.llm_profile_id IS NOT NULL
  AND EXISTS (SELECT 1 FROM task_llm_profiles x WHERE x.task_id=t.id AND x.profile_id=t.llm_profile_id);

-- 任务测试范围（资产覆盖度的分母 + 授权边界）。
--   自动填(source='auto')：insertAssets 顶层按 worker 显式插入的资产类型加保守范围
--     （root_domain→root_domain，subdomain/service/endpoint→subdomain(host)，ip→ip）；
--     side-effect 派生的资产不入范围（钩子在 handler 顶层，派生在 db 层内部）。
--   agent 填(source='agent')：add_task_scope 加 company/root_domain/subdomain/ip。
-- 覆盖度 = 匹配 active 行的 assets（分母）中，被 fact 节点锚定过的占比（分子）。
CREATE TABLE IF NOT EXISTS task_scope (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('company','root_domain','subdomain','ip','cidr','icp','keyword')),
    company_id  BIGINT REFERENCES companies(id) ON DELETE CASCADE,  -- kind='company'
    domain      TEXT,          -- root_domain / subdomain
    net         CIDR,          -- ip / cidr
    value       TEXT,          -- icp / keyword
    source      TEXT NOT NULL DEFAULT 'auto' CHECK (source IN ('auto','agent','manual')),
    reason      TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- 旧库升级：扩展任务范围，使其与企业范围的单文本框识别能力一致。
ALTER TABLE task_scope ADD COLUMN IF NOT EXISTS value TEXT;
ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS task_scope_kind_check;
ALTER TABLE task_scope ADD CONSTRAINT task_scope_kind_check
    CHECK (kind IN ('company','root_domain','subdomain','ip','cidr','icp','keyword'));
-- 去重：同一 task 的同一条范围只存一次（自动填批量插入靠它幂等）。
DROP INDEX IF EXISTS uq_task_scope;
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_scope_v2 ON task_scope(
    task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,''));
CREATE INDEX IF NOT EXISTS idx_ts_domain  ON task_scope(domain) WHERE kind IN ('root_domain','subdomain');
CREATE INDEX IF NOT EXISTS idx_ts_net     ON task_scope USING GIST(net inet_ops) WHERE kind IN ('ip','cidr');
CREATE INDEX IF NOT EXISTS idx_ts_company ON task_scope(company_id) WHERE kind = 'company';

-- =====================================================================
-- E. Agents / 提示词模板 / 变量目录
-- =====================================================================
CREATE TABLE IF NOT EXISTS agents (
    id                BIGSERIAL PRIMARY KEY,
    key               TEXT NOT NULL UNIQUE CHECK (key ~ '^[a-z][a-z0-9_]*$'),
    name              TEXT NOT NULL,
    description       TEXT,
    role              TEXT NOT NULL,
    builtin           BOOLEAN NOT NULL DEFAULT true,
    enabled           BOOLEAN NOT NULL DEFAULT true,
    llm_profile_id    BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,
    current_prompt_id BIGINT,
    max_turns         INTEGER NOT NULL DEFAULT 0,
    run_seconds       INTEGER NOT NULL DEFAULT 1200,
    web_search        BOOLEAN NOT NULL DEFAULT false,
    interactive_shell BOOLEAN NOT NULL DEFAULT false,
    wrapup_prompt     TEXT NOT NULL DEFAULT '',
    wrapup_max_turns  INTEGER NOT NULL DEFAULT 0,
    task_timeout_wrapup_prompt    TEXT NOT NULL DEFAULT '',
    task_timeout_wrapup_max_turns INTEGER NOT NULL DEFAULT 0,
    trigger_run_mode     TEXT    NOT NULL DEFAULT 'serial'  CHECK (trigger_run_mode IN ('serial','parallel')),
    trigger_merge_mode   TEXT    NOT NULL DEFAULT 'all' CHECK (trigger_merge_mode IN ('by_task','all','none')),
    trigger_max_parallel INTEGER NOT NULL DEFAULT 5,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT agents_role_ck CHECK (role IN ('goals','main','planner','worker','assistant'))
);
-- 加列迁移(已发版,旧库升级补列;新库 CREATE 已含。迁移不带 CHECK:旧库存量安全 + 后端写入白名单兜底)。
ALTER TABLE agents ADD COLUMN IF NOT EXISTS trigger_run_mode     TEXT    NOT NULL DEFAULT 'serial';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS trigger_merge_mode   TEXT    NOT NULL DEFAULT 'all';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS trigger_max_parallel INTEGER NOT NULL DEFAULT 5;
-- per-agent LLM 绑定(agent 级默认模型):列自初版即在上方 CREATE 中,此 ALTER 仅为极旧库兜底(幂等)。
ALTER TABLE agents ADD COLUMN IF NOT EXISTS llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL;
-- run_seconds 单次 run 墙钟默认 600→1200:只改列默认(影响将来新插入的行),不动旧库存量行。
ALTER TABLE agents ALTER COLUMN run_seconds SET DEFAULT 1200;
CREATE INDEX IF NOT EXISTS idx_agents_llm_profile ON agents(llm_profile_id) WHERE llm_profile_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_agents_upd ON agents;
CREATE TRIGGER trg_agents_upd BEFORE UPDATE ON agents
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS agent_prompts (
    id            BIGSERIAL PRIMARY KEY,
    agent_id      BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    version       INT NOT NULL,
    template_text TEXT NOT NULL,
    content_hash  TEXT NOT NULL DEFAULT '',   -- prompt 内容 hash（v4 P1 版本注册）
    note          TEXT,
    updated_by    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (agent_id, version)
);
-- 老库补列：content_hash 是 v4 P1 版本注册时加的，CREATE TABLE IF NOT EXISTS
-- 不会给已存在的表补列，缺它会令 ResetPromptToDefault 直接报 42703。
ALTER TABLE agent_prompts ADD COLUMN IF NOT EXISTS content_hash TEXT NOT NULL DEFAULT '';
-- 循环外键：agents.current_prompt_id → agent_prompts.id（需在两表创建后加）
DO $$ BEGIN
    ALTER TABLE agents ADD CONSTRAINT fk_agents_curprompt
        FOREIGN KEY (current_prompt_id) REFERENCES agent_prompts(id) ON DELETE SET NULL;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

CREATE TABLE IF NOT EXISTS agent_prompt_vars (
    id          BIGSERIAL PRIMARY KEY,
    agent_id    BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    var_name    TEXT NOT NULL,
    description TEXT,
    example     TEXT,
    source      TEXT NOT NULL CHECK (source IN ('exploration','runtime','distilled')),
    UNIQUE (agent_id, var_name)
);

-- =====================================================================
-- F. MCP 服务
-- =====================================================================
CREATE TABLE IF NOT EXISTS mcp_servers (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    transport   TEXT NOT NULL CHECK (transport IN ('stdio','http','sse')),
    command     TEXT,
    args        JSONB NOT NULL DEFAULT '[]',
    env         JSONB NOT NULL DEFAULT '{}',
    url         TEXT,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    insecure    BOOLEAN NOT NULL DEFAULT false,  -- http: 跳过 TLS 证书校验(自签证书场景, issue #108)
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Allow legacy MCP SSE servers on databases created before SSE support.
ALTER TABLE mcp_servers DROP CONSTRAINT IF EXISTS mcp_servers_transport_check;
ALTER TABLE mcp_servers ADD CONSTRAINT mcp_servers_transport_check
    CHECK (transport IN ('stdio','http','sse'));
-- 旧库补列(schema.sql 每次启动都会 Exec)。
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS insecure BOOLEAN NOT NULL DEFAULT false;
DROP TRIGGER IF EXISTS trg_mcp_upd ON mcp_servers;
CREATE TRIGGER trg_mcp_upd BEFORE UPDATE ON mcp_servers
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS mcp_tools_cache (
    id            BIGSERIAL PRIMARY KEY,
    server_id     BIGINT NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
    tool_name     TEXT NOT NULL,
    description   TEXT,
    schema        JSONB,
    discovered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (server_id, tool_name)
);

-- =====================================================================
-- G. 可见性：agent × mcp / skill
-- =====================================================================
CREATE TABLE IF NOT EXISTS agent_visibility (
    agent_id      BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    resource_kind TEXT   NOT NULL CHECK (resource_kind IN ('mcp')),
    resource_id   BIGINT NOT NULL,
    mcp_tool_name TEXT   NOT NULL DEFAULT '',
    enabled       BOOLEAN NOT NULL DEFAULT true,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, resource_kind, resource_id, mcp_tool_name)
);
CREATE INDEX IF NOT EXISTS idx_vis_resource ON agent_visibility(resource_kind, resource_id);

CREATE TABLE IF NOT EXISTS agent_skill_visibility (
    agent_id   BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    skill_name TEXT   NOT NULL,
    enabled    BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, skill_name)
);
CREATE INDEX IF NOT EXISTS idx_askv_skill ON agent_skill_visibility(skill_name);

-- Skill 调用账本（见 db/skill_usage.go）。一次 Skill() 调用一行，只记维度不记正文。
-- 刻意不设外键：任务/会话删除后统计仍要保留（与 llm_usage 同理），skill 本身也只是
-- 文件系统上的目录名，没有对应的表。
CREATE TABLE IF NOT EXISTS skill_usage (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    skill          TEXT NOT NULL,
    agent_key      TEXT,
    task_id        BIGINT,
    exploration_id BIGINT,
    intent_id      BIGINT,
    session_id     TEXT,
    args_len       INTEGER NOT NULL DEFAULT 0,
    -- false = 模型点名了一个不存在的 skill(未命中)。这类行同样保留：它反映"想用但没有"
    -- 的缺口，是补 skill 的依据。
    found          BOOLEAN NOT NULL DEFAULT true
);
CREATE INDEX IF NOT EXISTS idx_skill_usage_skill ON skill_usage(skill, ts DESC);
CREATE INDEX IF NOT EXISTS idx_skill_usage_task  ON skill_usage(task_id);

-- 工具调用账本（见 db/tool_usage.go）。一次实际 CoreTool.Call 一行，只记归属维度，
-- 不保存工具参数或返回内容。刻意不设外键，任务、会话或自定义工具删除后仍保留统计。
CREATE TABLE IF NOT EXISTS tool_usage (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    tool_key       TEXT NOT NULL,
    agent_key      TEXT,
    task_id        BIGINT,
    exploration_id BIGINT,
    intent_id      BIGINT,
    session_id     TEXT
);
CREATE INDEX IF NOT EXISTS idx_tool_usage_tool ON tool_usage(tool_key, ts DESC);
CREATE INDEX IF NOT EXISTS idx_tool_usage_task ON tool_usage(task_id);

-- =====================================================================
-- H. 内置工具目录
-- =====================================================================
CREATE TABLE IF NOT EXISTS tools (
    key         TEXT PRIMARY KEY,
    system      BOOLEAN NOT NULL DEFAULT true,
    description TEXT    NOT NULL DEFAULT '',
    schema      JSONB   NOT NULL DEFAULT '{}',
    agents      JSONB   NOT NULL DEFAULT '[]',
    enabled     BOOLEAN NOT NULL DEFAULT true,
    kind        TEXT    NOT NULL DEFAULT 'builtin',
    exec        JSONB   NOT NULL DEFAULT '{}',
    deferred    BOOLEAN NOT NULL DEFAULT false,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_tools_upd ON tools;
CREATE TRIGGER trg_tools_upd BEFORE UPDATE ON tools
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- I. 会话（对话页）
-- =====================================================================
CREATE TABLE IF NOT EXISTS conversations (
    id             BIGSERIAL PRIMARY KEY,
    agent_key      TEXT NOT NULL,
    title          TEXT NOT NULL DEFAULT '',
    llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,
    pinned_at      TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS pinned_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_conversations_llm_profile ON conversations(llm_profile_id) WHERE llm_profile_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_conversations_pinned ON conversations(pinned_at DESC) WHERE pinned_at IS NOT NULL;
DROP TRIGGER IF EXISTS trg_conversations_upd ON conversations;
CREATE TRIGGER trg_conversations_upd BEFORE UPDATE ON conversations
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS conversation_activities (
    id                 BIGSERIAL PRIMARY KEY,
    conversation_id    BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    worker             TEXT,
    kind               TEXT,
    tool               TEXT,
    tool_use_id        TEXT,
    is_error           BOOLEAN NOT NULL DEFAULT false,
    summary            TEXT,
    detail             TEXT,
    input_tokens       INTEGER,
    output_tokens      INTEGER,
    cache_read_tokens  INTEGER,
    cache_write_tokens INTEGER,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_conv_act ON conversation_activities(conversation_id, id);
CREATE INDEX IF NOT EXISTS idx_conv_act_tool_call ON conversation_activities(conversation_id, tool_use_id, id)
  WHERE kind IN ('tool_use', 'tool_result');

-- ---------------------------------------------------------------------
-- I.1 单入口目标编排（conversation_goals / goal_events）
-- 会话目标是"用户一句话大目标"的持久状态机；子任务由 auto 经 spawn_task 派生，
-- 通过 plan JSON 里的 task_id 关联。任务图仍是执行真值，本表是会话侧视图/游标。
-- 全量幂等：启动每次重放 schema.sql。
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS conversation_goals (
    id              BIGSERIAL PRIMARY KEY,
    conversation_id BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    goal_text       TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'active'
                      CHECK (status IN ('active','planning','running','settled','abandoned','blocked')),
    -- plan: [{task_id, description, goal, depends_on:[idx], expected, status}]
    plan            JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- 可核验验收标准（goal_open 时可选提供）；goal_settle 服务端据此闸门收敛
    acceptance      TEXT NOT NULL DEFAULT '',
    -- 目标级预算上限（USD/token）；0=不限。子任务 spawn 时把剩余额度透传约束
    budget_usd      DOUBLE PRECISION NOT NULL DEFAULT 0,
    budget_tokens   BIGINT NOT NULL DEFAULT 0,
    -- 事件注入游标：已注入到会话 transcript 的最后一个 goal_events.id
    last_injected_event_id BIGINT NOT NULL DEFAULT 0,
    require_plan_confirm BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_conv_goals_conv ON conversation_goals(conversation_id, status);
DROP TRIGGER IF EXISTS trg_conv_goals_upd ON conversation_goals;
CREATE TRIGGER trg_conv_goals_upd BEFORE UPDATE ON conversation_goals
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 回灌事件账本：先落库（at-least-once），注入 transcript 成功后置 injected=true。
-- 唯一键防同一里程碑重复注入；event_key = goal_id:task_id:kind:milestone。
CREATE TABLE IF NOT EXISTS goal_events (
    id              BIGSERIAL PRIMARY KEY,
    goal_id         BIGINT NOT NULL REFERENCES conversation_goals(id) ON DELETE CASCADE,
    conversation_id BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    task_id         BIGINT,
    kind            TEXT NOT NULL,
    event_key       TEXT NOT NULL,
    payload         TEXT NOT NULL DEFAULT '',
    injected        BOOLEAN NOT NULL DEFAULT false,
    injected_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_goal_events_key ON goal_events(goal_id, event_key);
CREATE INDEX IF NOT EXISTS idx_goal_events_pending ON goal_events(goal_id, injected, id);

-- 任务幂等键：spawn_task 重试不建重复任务。NULL 表示普通任务不受约束。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS idempotency_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_tasks_idempotency ON tasks(idempotency_key) WHERE idempotency_key IS NOT NULL;

-- =====================================================================
-- J. Agent 触发器
-- =====================================================================
CREATE TABLE IF NOT EXISTS agent_triggers (
    id                          BIGSERIAL PRIMARY KEY,
    agent_key                   TEXT NOT NULL,
    enabled                     BOOLEAN NOT NULL DEFAULT true,
    interval_sec                INTEGER NOT NULL DEFAULT 0,
    on_finding                  BOOLEAN NOT NULL DEFAULT false,
    on_goal_met                 BOOLEAN NOT NULL DEFAULT false,
    on_task_timeout             BOOLEAN NOT NULL DEFAULT false,
    on_tool_call                BOOLEAN NOT NULL DEFAULT false,
    on_task_create              BOOLEAN NOT NULL DEFAULT false,
    interval_message            TEXT NOT NULL DEFAULT '',
    finding_message             TEXT NOT NULL DEFAULT '',
    goal_message                TEXT NOT NULL DEFAULT '',
    task_timeout_message        TEXT NOT NULL DEFAULT '',
    tool_call_message           TEXT NOT NULL DEFAULT '',
    task_create_message         TEXT NOT NULL DEFAULT '',
    tool_names                  TEXT NOT NULL DEFAULT '',
    last_fire                   TIMESTAMPTZ,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_agent_triggers_agent ON agent_triggers(agent_key);
-- 加列迁移(已发版,旧库升级补列;新库 CREATE 已含这些列,ALTER 为 no-op)。幂等,每次启动可重复执行。
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS on_tool_call        BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS tool_call_message   TEXT    NOT NULL DEFAULT '';
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS tool_names          TEXT    NOT NULL DEFAULT '';
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS on_task_create      BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS task_create_message TEXT    NOT NULL DEFAULT '';
-- 运维可见性：停滞触发（僵尸任务）与预算耗尽触发。
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS on_task_stall        BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS task_stall_message   TEXT    NOT NULL DEFAULT '';
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS on_budget_exhausted  BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE agent_triggers ADD COLUMN IF NOT EXISTS budget_message       TEXT    NOT NULL DEFAULT '';
DROP TRIGGER IF EXISTS trg_agent_triggers_upd ON agent_triggers;
CREATE TRIGGER trg_agent_triggers_upd BEFORE UPDATE ON agent_triggers
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS scheduler_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);

-- =====================================================================
-- K. 拦截规则
-- =====================================================================
CREATE TABLE IF NOT EXISTS intercept_rules (
    id              BIGSERIAL PRIMARY KEY,
    name            TEXT NOT NULL,
    enabled         BOOLEAN NOT NULL DEFAULT true,
    priority        INTEGER NOT NULL DEFAULT 0,
    match_target    TEXT NOT NULL CHECK (match_target IN ('tool_name', 'tool_input')),
    match_type      TEXT NOT NULL CHECK (match_type IN ('string', 'regex')),
    pattern         TEXT NOT NULL,
    action          TEXT NOT NULL CHECK (action IN ('allow', 'deny', 'ask')),
    message         TEXT NOT NULL DEFAULT '',
    timeout_enabled BOOLEAN NOT NULL DEFAULT true,
    timeout_seconds INTEGER NOT NULL DEFAULT 60,
    timeout_action  TEXT    NOT NULL DEFAULT 'deny',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
DROP TRIGGER IF EXISTS trg_intercept_rules_upd ON intercept_rules;
CREATE TRIGGER trg_intercept_rules_upd BEFORE UPDATE ON intercept_rules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS intercept_pending (
    id              BIGSERIAL PRIMARY KEY,
    rule_id         BIGINT REFERENCES intercept_rules(id) ON DELETE SET NULL,
    conversation_id BIGINT REFERENCES conversations(id) ON DELETE CASCADE,
    task_id         TEXT,
    agent_name      TEXT NOT NULL DEFAULT '',
    tool_name       TEXT NOT NULL,
    tool_input      JSONB NOT NULL DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'allowed', 'denied', 'timeout')),
    -- 判定理由:规则命中时为规则 message;LLM 兜底判定时为模型给的简短理由(前缀 [模型])。
    reason          TEXT NOT NULL DEFAULT '',
    decided_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_intercept_pending_status ON intercept_pending(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_intercept_pending_task   ON intercept_pending(task_id, created_at DESC);

-- 拦截规则变更审计（append-only 哈希链）：谁在何时创建/修改/删除/切换了哪条规则。
-- 规则变更是系统级操作，没有 task/intent 上下文，故独立成链。
-- 每次变更记 before/after 快照，链哈希让"删改审计记录本身"可被发现。
CREATE TABLE IF NOT EXISTS intercept_rule_changes (
    id          BIGSERIAL PRIMARY KEY,
    ts          TIMESTAMPTZ NOT NULL DEFAULT now(),
    scope       TEXT NOT NULL DEFAULT 'command' CHECK (scope IN ('command','asset','task')),
    action      TEXT NOT NULL CHECK (action IN ('create','update','delete','toggle')),
    rule_id     BIGINT NOT NULL,
    rule_name   TEXT NOT NULL DEFAULT '',
    actor       TEXT NOT NULL DEFAULT '',       -- 来源标识（如 api / username，取不到留空）
    before      JSONB,                          -- 变更前规则快照；create 为 NULL
    after       JSONB,                          -- 变更后规则快照；delete 为 NULL
    prev_hash   TEXT NOT NULL DEFAULT '',
    event_hash  TEXT NOT NULL DEFAULT ''
);
-- 旧库幂等补列（本会话早前建过无 scope 的版本）。
ALTER TABLE intercept_rule_changes ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT 'command';
CREATE INDEX IF NOT EXISTS idx_rule_changes_rule ON intercept_rule_changes(scope, rule_id, id);
CREATE INDEX IF NOT EXISTS idx_rule_changes_ts   ON intercept_rule_changes(ts DESC);

-- 统一治理事件链（Governance Thread）：配置/规则/审批/授权/任务生命周期共用一条
-- append-only 哈希链，caused_by 因果指针把"配置变更→审批决策→产出结论"串起来。
-- before/after/detail 存证据快照；可选 HMAC 让有库权限的删改也可发现。
CREATE TABLE IF NOT EXISTS governance_events (
    id          BIGSERIAL PRIMARY KEY,
    ts          TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind        TEXT NOT NULL,
    scope       TEXT NOT NULL DEFAULT '',
    ref         TEXT NOT NULL DEFAULT '',
    actor       TEXT NOT NULL DEFAULT '',
    caused_by   BIGINT NOT NULL DEFAULT 0,
    before      JSONB,
    after       JSONB,
    detail      TEXT NOT NULL DEFAULT '',
    prev_hash   TEXT NOT NULL DEFAULT '',
    event_hash  TEXT NOT NULL DEFAULT '',
    signature   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_gov_events_kind  ON governance_events(kind, id);
CREATE INDEX IF NOT EXISTS idx_gov_events_scope ON governance_events(scope, id);
CREATE INDEX IF NOT EXISTS idx_gov_events_ref   ON governance_events(ref, id);
CREATE INDEX IF NOT EXISTS idx_gov_events_cause ON governance_events(caused_by);
-- 补旧库:reason 列(已发版,加列要带 IF NOT EXISTS)。
ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS reason TEXT NOT NULL DEFAULT '';
-- Detail payloads are lazy-loaded; NULL preserves the meaning of legacy history.
ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS audit JSONB;
ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS decision_source TEXT NOT NULL DEFAULT '';
UPDATE intercept_pending SET decision_source=CASE WHEN rule_id IS NOT NULL THEN 'rule'
 WHEN reason LIKE '[模型]%' THEN 'model' ELSE 'unknown' END WHERE decision_source='';

-- =====================================================================
-- L. 漏洞发现持久化
-- =====================================================================
CREATE TABLE IF NOT EXISTS findings (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    node_id     BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    vulnclass   TEXT NOT NULL DEFAULT '',
    -- 漏洞名称(可读标题)；为空时前端回退展示 vulnclass。severity 取值：
    -- critical 严重 / high 高 / medium 中 / low 低（不加 CHECK，与 status 一致由 server 白名单校验）。
    name        TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL DEFAULT '',
    evidence    TEXT NOT NULL DEFAULT '',
    worker      TEXT NOT NULL DEFAULT '',
    asset_ids   JSONB NOT NULL DEFAULT '[]',
    -- 处置状态：pending 待处理 / in_progress 处理中 / confirmed 已确认 / resolved 已处理 / fixed 已修复 /
    -- false_positive 误报 / ignored 忽略 / duplicate 重复 / risk_accepted 风险接受。
    -- 取值不加 CHECK：旧库靠下面的 ALTER 补列,CHECK 无法回填,统一由 server 侧白名单校验。
    status      TEXT NOT NULL DEFAULT 'pending',
    -- 漏洞详细报告(Markdown)；默认空,仅详情页读取/展示,不进列表接口以免 payload 膨胀。
    report      TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE findings ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS name   TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS report TEXT NOT NULL DEFAULT '';
-- 幂等键：同一任务内相同意图 + 漏洞类别/名称 + 资产集合只保留一条 finding，
-- 避免崩溃重跑把同一个漏洞重复入库、重复推送、重复计入报告。
ALTER TABLE findings ADD COLUMN IF NOT EXISTS dedupe_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_findings_dedupe
    ON findings(task_id, dedupe_key) WHERE dedupe_key IS NOT NULL;
-- P1-M2 白盒源码工件：带文件/行号/规则的结构化位置，供人工复核与黑/白盒去重。
-- 只作证据锚点，不驱动 verification 升格（升格仍只看 proof 流量绑定或独立复测）。
ALTER TABLE findings ADD COLUMN IF NOT EXISTS source_refs JSONB NOT NULL DEFAULT '[]'::jsonb;
-- P1-M3 补丁草案：一条 finding 最多一条草案（一一对应，可重放、可审阅）。
-- diff 落盘在 <task>/patches/<finding_id>.diff，表里存路径 + hash + 验证结论，
-- 绝不把补丁应用到用户仓库；verify_result 只由工件比对派生（fixed/inconclusive）。
CREATE TABLE IF NOT EXISTS finding_patch_drafts (
    finding_id      BIGINT PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
    task_id         BIGINT,
    file            TEXT NOT NULL,
    line            INTEGER NOT NULL,
    rule_id         TEXT NOT NULL DEFAULT '',
    cwe             TEXT NOT NULL DEFAULT '',
    fingerprint     TEXT NOT NULL DEFAULT '',
    remediation     TEXT NOT NULL DEFAULT '',
    summary         TEXT NOT NULL DEFAULT '',
    diff_path       TEXT NOT NULL DEFAULT '',
    diff_sha256     TEXT NOT NULL DEFAULT '',
    applicable      BOOLEAN NOT NULL DEFAULT FALSE,
    verify_result   TEXT NOT NULL DEFAULT '',
    verify_note     TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_patch_drafts_task ON finding_patch_drafts(task_id);
-- verification：机器可核验等级，与人工处置 status 正交（一个是「修了没」，一个是「是不是真的」）。
--   unverified 只有上报者的文字自述（evidence 文本），没有可复现工件，**还没人独立核过**
--   untestable 独立复核**真的试过**，但被环境/凭据/网络位置/时序挡住，无法判定；
--              不是「已证伪」（既不背书也不否定这个漏洞），而是「测不了」——
--              与 unverified 分开记，规划者才不会把「已试过且被挡」的条目反复派复核
--   verified   绑定了 role=proof/verification 的真实流量快照，或独立复测结论为 reproduced/fixed
--              或独立复核结论为 reproduced
-- 升级只能来自平台工件（采集到的请求/响应、复测/复核 agent 的结论），模型自述不升级——
-- 与事实节点的 observed/candidate 同一口径（见 db/constants.go StateFact*）。
-- verification_note 记等级来源（proof_traffic / retest:reproduced / retest:fixed /
-- review:reproduced / review:inconclusive），只读展示用。
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verification TEXT NOT NULL DEFAULT 'unverified';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verification_note TEXT NOT NULL DEFAULT '';
-- P19-8 持久化复检台账：不新增触发者（人工复测仍由用户在详情页点，规划复核仍由
-- planner 派 review 意图），只把「谁在什么时候复检、结论是什么」记下来，给规划器
-- 判断「这条洞刚复检过、别立刻再派」。机械重放 replay_finding_evidence 只读，
-- 不写台账——否则重放会被误当成一次新的独立复检。
ALTER TABLE findings ADD COLUMN IF NOT EXISTS last_checked_at TIMESTAMPTZ;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS last_check_source TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS finding_checks (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    verdict TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_checks_finding
    ON finding_checks(finding_id, created_at DESC);
-- P8-3 漏洞结构化富化：CVSS 向量 / 影响 / 修复建议。与 severity(人工处置分级) 正交，
-- 由 report_finding 就地落库，报告渲染直接消费，替代塞在自由文本 report 里的做法。
-- 不加 CHECK：CVSS 向量由 server 侧宽松校验，避免旧库回填被约束卡住。
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_vector TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS impact TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS remediation TEXT NOT NULL DEFAULT '';
-- 详细报告的来源：'' 未写 / 'agent' reporter 模型撰写 / 'template' 结构化字段自动编排。
-- 存在的理由是「模板报告」与「模型报告」的可信度不同：前者是对已落库事实的编排，
-- 不新增任何判断，导出给客户时要能一眼分辨，模型额度恢复后也要能精确列出「待升级」。
ALTER TABLE findings ADD COLUMN IF NOT EXISTS report_source TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_findings_task ON findings(task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_time ON findings(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status, created_at DESC);
-- 「按资产」视图靠 asset_ids @> '[<id>]' 反查发现,没有这个 GIN 索引就是全表扫。
CREATE INDEX IF NOT EXISTS idx_findings_asset_ids ON findings USING GIN(asset_ids jsonb_path_ops);

-- 手动复测属于独立会话；结论与原漏洞处置状态分开保存。
CREATE TABLE IF NOT EXISTS finding_retests (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    conversation_id BIGINT UNIQUE REFERENCES conversations(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','completed','failed','stopped')),
    verdict TEXT NOT NULL DEFAULT '' CHECK (verdict IN ('','reproduced','fixed','inconclusive')),
    notes TEXT NOT NULL DEFAULT '',
    snapshot JSONB NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_finding_retests_history ON finding_retests(finding_id, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_finding_retests_active ON finding_retests(finding_id)
    WHERE status IN ('pending','running');

-- 删除会话保留复测记录，同时解除尚未结束的复测占用。
CREATE OR REPLACE FUNCTION stop_deleted_conversation_retest() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE finding_retests SET status='stopped', error='复测会话已删除', finished_at=now()
    WHERE conversation_id=OLD.id AND status IN ('pending','running');
    RETURN OLD;
END;
$$;
DROP TRIGGER IF EXISTS trg_conversation_retest_delete ON conversations;
CREATE TRIGGER trg_conversation_retest_delete BEFORE DELETE ON conversations
    FOR EACH ROW EXECUTE FUNCTION stop_deleted_conversation_retest();

ALTER TABLE findings ADD COLUMN IF NOT EXISTS evidence_version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS report_evidence_version BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS traffic_evidence_snapshots (
    id TEXT PRIMARY KEY,
    source_traffic_id TEXT NOT NULL,
    captured_at BIGINT NOT NULL,
    url TEXT NOT NULL,
    method TEXT NOT NULL,
    status INTEGER NOT NULL,
    content_type TEXT NOT NULL DEFAULT '',
    req_head TEXT NOT NULL,
    resp_head TEXT NOT NULL,
    req_hash TEXT NOT NULL,
    resp_hash TEXT NOT NULL,
    req_len BIGINT NOT NULL,
    resp_len BIGINT NOT NULL,
    unreferenced_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS finding_traffic_bindings (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    snapshot_id TEXT NOT NULL REFERENCES traffic_evidence_snapshots(id),
    role TEXT NOT NULL DEFAULT 'supporting',
    note TEXT NOT NULL DEFAULT '',
    position INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(finding_id, snapshot_id)
);
CREATE INDEX IF NOT EXISTS idx_finding_traffic_order ON finding_traffic_bindings(finding_id, position, id);
CREATE INDEX IF NOT EXISTS idx_finding_traffic_snapshot ON finding_traffic_bindings(snapshot_id);

-- 复现步骤结构化落库：agent 执行利用的同时,把每一步的原始请求/响应报文
-- (request/response 存完整可重放 RAW 报文)与「为什么这么发」(why)结构化记录,
-- 而不是事后在 report 自由文本里重构。没有预期结果字段——只留观测到的真实包。
-- traffic_id 可选,关联已录制的真实流量(与 finding_traffic_bindings 的
-- snapshot_id 不同——这里存的是源流量 ID,报告渲染时按它查快照并把该步截图
-- 插到步骤下方,不重建一套证据体系)。step_index 从 1 开始,按序展示。
CREATE TABLE IF NOT EXISTS finding_reproduction_steps (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    step_index  INTEGER NOT NULL,
    request     TEXT NOT NULL DEFAULT '',
    response    TEXT NOT NULL DEFAULT '',
    expected    TEXT NOT NULL DEFAULT '',  -- 历史列:已停用,存量数据保留,新报告不再读写
    why         TEXT NOT NULL DEFAULT '',  -- 历史列:已停用,存量数据保留,新报告不再读写
    traffic_id  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(finding_id, step_index)
);
-- 存量库升级:expected→why→最终仅 RAW 报文+traffic_id。两个历史列保留仅为兼容旧数据,代码不再读写。
ALTER TABLE finding_reproduction_steps ADD COLUMN IF NOT EXISTS why TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_finding_repro_order ON finding_reproduction_steps(finding_id, step_index, id);

-- P8-2 前端截图存档：用户在流量模块查看某条绑定的报文详情时，前端用真实 UI
-- 渲染该报文 pane 并截图回传，这里按 binding 存一份 PNG。导出报告时优先用这份
-- 真实截图，无截图时才回退到服务端矢量复刻。binding 一条只留一份最新截图。
CREATE TABLE IF NOT EXISTS finding_traffic_shots (
    id          BIGSERIAL PRIMARY KEY,
    binding_id  BIGINT NOT NULL UNIQUE REFERENCES finding_traffic_bindings(id) ON DELETE CASCADE,
    png         BYTEA NOT NULL,
    width       INTEGER NOT NULL,
    height      INTEGER NOT NULL,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_traffic_shots_binding ON finding_traffic_shots(binding_id);

-- 步骤级截图：复现步骤的「截图位」允许人工跳包截图、上传或粘贴补图。
-- 与 binding 级截图分开存：一步一图，TCP/无流量步骤也能挂图（binding 级挂不上）。
-- request_sha 记录填充这张图时的步骤请求报文指纹，步骤被改写后可据此提示「截图已过期」，
-- 避免把旧图当成本次步骤的证据导出。step 删除/重建不会带走图片，只让它变成待确认状态。
CREATE TABLE IF NOT EXISTS finding_reproduction_shots (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    step_index  INTEGER NOT NULL,
    request_sha TEXT NOT NULL DEFAULT '',
    png         BYTEA NOT NULL,
    width       INTEGER NOT NULL,
    height      INTEGER NOT NULL,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(finding_id, step_index)
);
CREATE INDEX IF NOT EXISTS idx_finding_repro_shots_finding ON finding_reproduction_shots(finding_id);

-- 回填：本次改造之前就已绑定过 proof/verification 流量、或已复测确认过的漏洞，
-- 等级本来就是 verified，只是当时没有这一列。幂等（只动 unverified 行），
-- 每次启动重放都跑一遍也就等于把「改造前的老账」结清，不会覆盖之后的新状态。
UPDATE findings f SET verification='verified', verification_note='proof_traffic'
 WHERE f.verification='unverified'
   AND EXISTS (SELECT 1 FROM finding_traffic_bindings b
                WHERE b.finding_id=f.id AND b.role IN ('proof','verification'));
UPDATE findings f SET verification='verified', verification_note='retest:'||r.verdict
  FROM finding_retests r
 WHERE r.finding_id=f.id AND r.status='completed' AND r.verdict IN ('reproduced','fixed')
   AND f.verification='unverified';

-- =====================================================================
-- M. 后端日志持久化
-- =====================================================================
CREATE TABLE IF NOT EXISTS server_logs (
    id         BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    level      TEXT NOT NULL DEFAULT 'info',
    tag        TEXT NOT NULL DEFAULT '',
    text       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_server_logs_id ON server_logs(id DESC);

-- Independent /btw history and the latest provider-ready main checkpoint.
CREATE TABLE IF NOT EXISTS side_question_sessions (
    session_key TEXT PRIMARY KEY,
    conversation_id BIGINT REFERENCES conversations(id) ON DELETE CASCADE,
    task_id BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id BIGINT REFERENCES explorations(id) ON DELETE CASCADE,
    intent_id BIGINT REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    run_id BIGINT NOT NULL,
    version BIGINT NOT NULL,
    snapshot JSONB NOT NULL,
    generation BIGINT NOT NULL DEFAULT 0,
    CHECK ((conversation_id IS NOT NULL AND task_id IS NULL AND exploration_id IS NULL AND intent_id IS NULL)
        OR (conversation_id IS NULL AND task_id IS NOT NULL AND exploration_id IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_side_sessions_conv ON side_question_sessions(conversation_id);
CREATE INDEX IF NOT EXISTS idx_side_sessions_task ON side_question_sessions(task_id);
CREATE INDEX IF NOT EXISTS idx_side_sessions_exp ON side_question_sessions(exploration_id);
CREATE INDEX IF NOT EXISTS idx_side_sessions_intent ON side_question_sessions(intent_id);

CREATE TABLE IF NOT EXISTS side_question_requests (
    id TEXT PRIMARY KEY,
    ordinal BIGSERIAL UNIQUE,
    session_key TEXT NOT NULL REFERENCES side_question_sessions(session_key) ON DELETE CASCADE,
    generation BIGINT NOT NULL,
    client_id TEXT NOT NULL,
    question TEXT NOT NULL,
    answer TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK(status IN ('running','completed','failed','cancelled','interrupted')),
    error TEXT NOT NULL DEFAULT '',
    model JSONB NOT NULL,
    snapshot_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    sequence BIGINT NOT NULL DEFAULT 0,
    usage JSONB NOT NULL DEFAULT '{}',
    UNIQUE(session_key,generation,client_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_side_request_running ON side_question_requests(session_key) WHERE status='running';
CREATE INDEX IF NOT EXISTS idx_side_requests_history ON side_question_requests(session_key,ordinal DESC);

-- Additive v3 archive fields; old archives restore these as empty objects.
ALTER TABLE side_question_sessions ADD COLUMN IF NOT EXISTS memory JSONB NOT NULL DEFAULT '{}';
ALTER TABLE side_question_requests ADD COLUMN IF NOT EXISTS context_info JSONB NOT NULL DEFAULT '{}';

-- =====================================================================
-- 资产拦截规则（全局黑名单）
-- 独立于 §K 命令拦截(intercept_rules)：intercept_rules 匹配工具名/入参文本，
-- 这张表匹配「目标资产」——全等/模糊的域名·IP·URL 以及 CIDR 网段。
-- 仅存规则；具体的匹配/拦截逻辑在别处实现。
-- kind 七种：
--   exact_domain / exact_ip / exact_url  —— 全等匹配
--   fuzzy_domain / fuzzy_ip / fuzzy_url  —— 模糊匹配
--   cidr                                 —— CIDR 网段
-- =====================================================================
CREATE TABLE IF NOT EXISTS asset_intercept_rules (
    id          BIGSERIAL PRIMARY KEY,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    kind        TEXT NOT NULL CHECK (kind IN (
                    'exact_domain', 'exact_ip', 'exact_url',
                    'fuzzy_domain', 'fuzzy_ip', 'fuzzy_url',
                    'cidr')),
    pattern     TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    builtin     BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_asset_intercept_enabled ON asset_intercept_rules(enabled);
DROP TRIGGER IF EXISTS trg_asset_intercept_rules_upd ON asset_intercept_rules;
CREATE TRIGGER trg_asset_intercept_rules_upd BEFORE UPDATE ON asset_intercept_rules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- 任务级资产拦截/允许规则
-- 与全局 asset_intercept_rules 同构（kind/pattern/note/enabled），但按 task_id
-- 关联、随任务级联删除；创建任务时录入、任务详情里可编辑。
-- action: 'block'=拦截(禁止测试)  'allow'=允许(白名单)。
-- 执行判定：先按 拦截规则(全局 ∪ 任务block) 匹配，命中即禁止；未命中且该任务存在
-- 启用的 allow 规则时，须命中某条 allow 才放行，否则「不允许测试」。
-- =====================================================================
CREATE TABLE IF NOT EXISTS task_intercept_rules (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    action      TEXT NOT NULL DEFAULT 'block' CHECK (action IN ('block','allow')),
    kind        TEXT NOT NULL CHECK (kind IN (
                    'exact_domain', 'exact_ip', 'exact_url',
                    'fuzzy_domain', 'fuzzy_ip', 'fuzzy_url',
                    'cidr')),
    pattern     TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_task_intercept_task ON task_intercept_rules(task_id);
-- 补旧库(本会话早前建过该表、无 action 列)：加列(带 IF NOT EXISTS)。
ALTER TABLE task_intercept_rules ADD COLUMN IF NOT EXISTS action TEXT NOT NULL DEFAULT 'block';
DROP TRIGGER IF EXISTS trg_task_intercept_rules_upd ON task_intercept_rules;
CREATE TRIGGER trg_task_intercept_rules_upd BEFORE UPDATE ON task_intercept_rules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- M. 漏洞 IM 推送
--
-- 三张表刻意分开，核心是**爆炸半径**：写漏洞的那个事务(RecordFindingTx，
-- 持任务行锁)只允许做一次盲 INSERT，不读渠道表、不跑用户的过滤规则。否则
-- 一条配错的 webhook 过滤条件就能污染/中止事务，导致漏洞存不进去。
--
--   notification_channels   渠道实例配置(可变、含凭据、UI 管理)
--   notification_events     事件事实(写漏洞事务内盲插，含渲染快照)
--   notification_deliveries 投递任务(事务外 fan-out 产生，承载状态/重试/批次)
-- =====================================================================

-- 渠道实例：同一 kind 可配任意多个(如「应急群」「日常群」各一个钉钉机器人)。
-- kind 取值由 server 侧白名单校验，不加 CHECK：与 findings.status 同理，
-- 后续加渠道不应要求改表结构。
CREATE TABLE IF NOT EXISTS notification_channels (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    -- dingtalk 钉钉 / feishu 飞书 / wecom 企业微信 / webhook 通用 / telegram / email
    kind         TEXT NOT NULL,
    enabled      BOOLEAN NOT NULL DEFAULT true,
    -- 凭据(明文存储，UI 掩码回显；见 server 侧 maskChannelSecrets)。六种渠道字段差异极大，
    -- 统一 JSONB + Go 侧按 kind 严格校验，避免为每渠道加一堆 NULL 列：
    --   dingtalk {webhook,secret}
    --   feishu   {webhook,secret}
    --   wecom    {webhook}
    --   webhook  {url,method,content_type,headers{},body_template}
    --   telegram {bot_token,chat_id,base_url}
    --   email    {host,port,username,password,from,to[],tls}
    config       JSONB NOT NULL DEFAULT '{}',
    -- 推送时机：realtime 命中即推 / digest 进批次按全局周期汇总成一条。
    mode         TEXT NOT NULL DEFAULT 'realtime',
    -- 过滤条件，字段全部可选(缺省=不过滤)：
    --   min_severity       ''|low|medium|high|critical
    --   task_ids/asset_ids 空数组=不限；非空则须交集非空
    --   vulnclass_include/exclude 关键词数组(大小写不敏感子串)；include 空=全收
    --   on_status_change   bool，仅 realtime 模式有意义
    filter       JSONB NOT NULL DEFAULT '{}',
    -- 每分钟投递上限；0=不限流。默认 20 对齐钉钉/企微官方硬限。
    -- 超限不丢消息，只把投递推迟到下一个 tick。
    rate_per_min INTEGER NOT NULL DEFAULT 20,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_notification_channels_upd ON notification_channels;
CREATE TRIGGER trg_notification_channels_upd BEFORE UPDATE ON notification_channels
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 事件事实。由 RecordFindingTx / 状态变更事务**同事务**写入，保证「漏洞落库」
-- 与「推送任务存在」原子一致——不存在提交成功但没入队、消息永久丢失的窗口。
-- snapshot 刻意冗余：漏洞事后会被改名/改级别/改状态，推送内容应反映「事发当时」，
-- 且 fan-out 与渲染不必回查 findings/tasks/assets 多张表。
-- finding 删除后事件不级联删除：与 findings 表「任务删除仍独立留存」的语义一致。
CREATE TABLE IF NOT EXISTS notification_events (
    id         BIGSERIAL PRIMARY KEY,
    -- finding_created | finding_status_changed
    kind       TEXT NOT NULL,
    finding_id BIGINT NOT NULL,
    snapshot   JSONB NOT NULL,
    -- fan-out 幂等标记：dispatcher 按此列取待分派事件，处理完置 true。
    -- 用列而非删行，以便投递历史能回溯到事件。
    fanned_out BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_notification_events_pending
    ON notification_events(id) WHERE NOT fanned_out;

-- 投递任务：一条事件 × 一个启用渠道 = 一行。fan-out 在事务外做，所以渠道
-- 后开不会补历史(与 agent_triggers 的「迟开 trigger 不补历史」语义一致，
-- 避免启用渠道时一次性刷屏历史积压)。
-- channel_id 级联删除：渠道配置都没了，其投递历史无意义。
CREATE TABLE IF NOT EXISTS notification_deliveries (
    id          BIGSERIAL PRIMARY KEY,
    event_id    BIGINT NOT NULL REFERENCES notification_events(id) ON DELETE CASCADE,
    channel_id  BIGINT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    -- pending 待发 / sent 已发 / failed 重试耗尽(可手动重发) / skipped 渠道停用或批次取消
    -- pending 待发 / sending 已被某 dispatcher 领取(租约未到期) / sent 已发 /
    -- failed 重试耗尽或永久失败(可手动重发) / skipped 渠道停用。取值不加 CHECK，
    -- 与 findings.status 同理，由 server 侧白名单校验。
    state       TEXT NOT NULL DEFAULT 'pending',
    attempts    INTEGER NOT NULL DEFAULT 0,
    -- 兼作「下次可领取时间」与「租约到期时间」：领取时把它推到未来即构成租约，
    -- 于是「租约未到期」与「未到重试时间」共用同一个条件表达，不需要额外的
    -- lease_until 列。进程崩溃留下的 sending 行会因租约到期被下一轮重新领取。
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error  TEXT NOT NULL DEFAULT '',
    -- digest 模式同批次共享；realtime 恒为 NULL。整批渲染成一条消息后一起置 sent。
    batch_id    BIGINT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    sent_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_due
    ON notification_deliveries(next_attempt_at) WHERE state='pending';
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_history
    ON notification_deliveries(id DESC);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_batch
    ON notification_deliveries(batch_id) WHERE batch_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_channel
    ON notification_deliveries(channel_id, id DESC);

-- =====================================================================
-- H. 方法学清单（技术覆盖度的分母）
-- =====================================================================
-- 与 task_scope 的资产覆盖度互补，两者回答不同问题：
--   资产覆盖度（task_scope + facts 锚点）：这个【资产】碰过没有
--   方法学覆盖（本表 + fact.payload.phase）：这类【手法】试过没有
-- 漏掉前者的典型症状是"每个资产都点了一下就认为测完了"，漏掉后者的症状是
-- "所有资产都只打了 SQL 注入，没试过上传/越权"。两张表合起来才是"广度 × 深度"。
--
-- 清单放在表里而不是写死在 prompt：运营可增删技术项、调权重，不必发版，
-- 也不会因为改默认 prompt 而踩 reseed 的坑。
--
-- 覆盖判定只看【事实】：意图派了但没结论不算覆盖（与「证据门槛」原则一致）。
-- worker 不需要认识这张表——事实的 phase 从所属意图继承（见 agent/tools.go）。
CREATE TABLE IF NOT EXISTS methodology_phases (
    id      TEXT PRIMARY KEY,               -- kebab-case，自解释，直接进模型上下文
    label   TEXT NOT NULL,                  -- 中文名（UI/报告用，不注入模型）
    grp     TEXT NOT NULL,                  -- recon / auth / inject / logic
    weight  INTEGER NOT NULL DEFAULT 1,     -- 未覆盖时的提示排序，越大越优先提示
    sort    INTEGER NOT NULL DEFAULT 0,
    enabled BOOLEAN NOT NULL DEFAULT true
);

-- 43 项默认清单，按"侦察 → 认证 → 注入 → 逻辑 → 非 Web 面"排列。
-- 只在缺失时插入（ON CONFLICT DO NOTHING）：绝不覆盖运营后的增删改，
-- 也不会因为 schema.sql 每次启动重放而复活被删的项。
--
-- nosql 必须单列（曾缺失）：worker 的 playbook 有 nosql 专属骨架、技能库有
-- nosql-injection，但清单里没有这一行——TechniqueCoverage 按 id 配表，未知 phase
-- 不计入覆盖，于是"测过 NoSQL"永远无法体现在 uncovered 里，planner 会反复重派。
INSERT INTO methodology_phases (id, label, grp, weight, sort) VALUES
    ('fingerprint',        '指纹与技术栈识别',   'recon',  2,  10),
    ('subdomain',          '子域与旁站枚举',     'recon',  2,  20),
    ('subdomain-takeover', '子域接管',           'recon',  3,  25),
    ('port-scan',          '端口与服务探测',     'recon',  1,  30),
    ('path-brute',         '目录与路径发现',     'recon',  2,  40),
    ('param-discovery',    '参数与隐藏入口发现', 'recon',  2,  50),
    ('source-leak',        '源码/备份/配置泄露', 'recon',  3,  60),
    ('weak-cred',          '弱口令与默认口令',   'auth',   3,  70),
    ('auth-bypass',        '认证绕过',           'auth',   3,  80),
    ('session-abuse',      '会话与令牌缺陷',     'auth',   3,  90),
    ('idor',               '越权与 IDOR',        'auth',   3, 100),
    ('authz-misconfig',    '授权配置缺陷',       'auth',   2, 110),
    ('api-abuse',          'API 滥用与批量赋值', 'auth',   2, 120),
    ('cors',               'CORS 跨域配置错误',  'auth',   2, 125),
    ('sqli',               'SQL 注入',           'inject', 3, 130),
    ('xss',                '跨站脚本',           'inject', 3, 140),
    ('hpp',                'HTTP 参数污染',      'inject', 2, 145),
    ('cmdi',               '命令注入',           'inject', 3, 150),
    ('nosql',              'NoSQL 注入',         'inject', 3, 155),
    ('ssti',               '模板注入',           'inject', 3, 160),
    ('graphql',            'GraphQL 与隐藏参数', 'inject', 2, 165),
    ('xxe',                'XML 外部实体',       'inject', 2, 170),
    ('deserialization',    '反序列化',           'inject', 3, 180),
    ('file-upload',        '文件上传',           'inject', 3, 190),
    ('crlf',               'CRLF 与邮件头注入',  'inject', 2, 195),
    ('path-traversal',     '路径穿越与文件读取', 'inject', 3, 200),
    ('open-redirect',      '开放重定向',         'inject', 2, 205),
    ('ssrf',               '服务端请求伪造',     'inject', 2, 210),
    ('websocket',          'WebSocket 安全',     'inject', 2, 215),
    ('logic-flaw',         '竞态与业务逻辑缺陷', 'logic',  2, 220),
    ('request-smuggling',  '请求走私与协议解析', 'inject', 3, 225),
    ('cache-deception',    'Web 缓存欺骗与投毒', 'logic',  2, 230),
    ('prototype-pollution','原型链污染',         'inject', 2, 235),
    -- 非 Web 面 10 项：资产表本就有 ip / service / app 三类，RCE 立足、扫到集群、
    -- 给了 App 包都是真实入口。此前只有技能没有清单行，planner 派不到、覆盖度也不计。
    -- weight 刻意给低（Web 项是 2~3）：未覆盖列表按 weight desc 排，
    -- 这样纯 Web 任务里它们落在末尾，只作为"目标确实有主机面时"的提示，不抢 Web 缺口。
    ('host-privesc',       '主机提权',           'host',   2, 300),
    ('lateral-movement',   '内网横向与隧道',     'host',   2, 310),
    ('ad-attack',          'AD 域内攻击',        'host',   2, 320),
    ('cloud-container',    '云与容器',           'cloud',  1, 330),
    ('mobile-app',         '移动端 App',         'mobile', 1, 340),
    ('llm-app',            'AI/LLM 应用',        'ai',     1, 350),
    ('binary-exploit',     '二进制利用',         'binary', 1, 360),
    ('reverse-analysis',   '逆向与反混淆',       'binary', 1, 370),
    ('crypto-attack',      '密码学攻击',         'crypto', 1, 380),
    ('forensics-stego',    '取证与隐写',         'forensics', 1, 390),
    -- 后渗透三条（方案 §4.1）：weight 低，仅「目标确有主机面」时提示，不抢 Web 缺口。
    ('postex',             '后渗透与持久化',     'host',   2, 400),
    ('persistence',        '持久化机制',         'host',   2, 410),
    ('credential-access',  '凭据获取与利用',     'host',   2, 420)
ON CONFLICT (id) DO NOTHING;

-- ---------------------------------------------------------------------------
-- 多源 SRC 摄取：平台注册表 + 任务级去重映射。
-- 设计要点（改动前先读）：
--   * 一个 source = 一家 SRC 平台，地址/凭证引用/轮询周期都是可配置项；
--     凭证本体存 settings KV（auth_key_ref 指向 key 名），沿用"明文落库 +
--     UI 只回显布尔 + 留空不变"的既有约定，不引入新的加密体系。
--   * external_tasks 是全自动轮询的命脉：复合唯一键 (source_id, external_id)
--     保证"同一家同一任务只记一次、不同家同 ID 不撞车"。没有它，多源轮询
--     每轮都会重复下发同一个外部任务，很快把自己淹没。
--   * 去重是任务级而非目标级：不同 SRC 面向不同业务，测试目标几乎不重叠，
--     故不做目标规范化/跨家合并——那些是为不存在的场景准备的复杂度。
--   * task_id 存 RAPIER 侧任务的 id，故意不加外键：任务删除走既有软删语义
--     （findings.task_id 置 NULL 保留行），这里只保留关联痕迹。
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS src_sources (
    id               BIGSERIAL PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,              -- 平台唯一标识，如 acme-src
    display_name     TEXT NOT NULL DEFAULT '',
    base_url         TEXT NOT NULL DEFAULT '',
    auth_key_ref     TEXT NOT NULL DEFAULT '',          -- settings KV 的 key 名；空=无需凭证
    adapter          TEXT NOT NULL DEFAULT 'generic',   -- generic(LLM 抽取) 或专用适配器名
    poll_interval_sec INTEGER NOT NULL DEFAULT 300,
    enabled          BOOLEAN NOT NULL DEFAULT false,
    last_sync_at     TIMESTAMPTZ,
    last_error       TEXT NOT NULL DEFAULT '',          -- 真故障：抓取失败/令牌失效/平台拒单
    last_note        TEXT NOT NULL DEFAULT '',          -- 状态说明：待报备/范围未变/闸门跳过
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 旧库补列：last_error 与 last_note 的语义分家（见 src_sources.go 注释）。
ALTER TABLE src_sources ADD COLUMN IF NOT EXISTS last_note TEXT NOT NULL DEFAULT '';

-- 平台公告（规则变更的唯一入口）。
-- 平台把"暂停收录/评分标准/测试规范"都发在 announcements 里，抓到就落库：
-- 既能在页面上看"最近发生了什么"，也能用 first_seen_at 判定"哪些是新增的"。
CREATE TABLE IF NOT EXISTS src_announcements (
    id            BIGSERIAL PRIMARY KEY,
    source_id     BIGINT NOT NULL REFERENCES src_sources(id) ON DELETE CASCADE,
    ext_id        TEXT NOT NULL,                       -- 平台侧文章标识（msg id 或 URL 哈希）
    title         TEXT NOT NULL DEFAULT '',
    url           TEXT NOT NULL DEFAULT '',
    excerpt       TEXT NOT NULL DEFAULT '',
    rule_hit      BOOLEAN NOT NULL DEFAULT false,      -- 是否像规则类公告
    category      TEXT NOT NULL DEFAULT 'announcement',-- announcement=公告 / security=安全动态
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_src_announcements UNIQUE (source_id, ext_id)
);

CREATE INDEX IF NOT EXISTS idx_src_announcements_source ON src_announcements(source_id, first_seen_at DESC);

-- 旧库补列：公告（tab=announcement）与安全动态（tab=security）共用一张表，
-- category 区分栏目；同一文章只会出现在一个 tab，ext_id 命名空间不冲突。
ALTER TABLE src_announcements ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'announcement';

CREATE TABLE IF NOT EXISTS external_tasks (
    id                BIGSERIAL PRIMARY KEY,
    source_id         BIGINT NOT NULL REFERENCES src_sources(id) ON DELETE CASCADE,
    external_id       TEXT NOT NULL,                    -- 平台侧任务 ID（原样）
    task_id           BIGINT,                           -- 关联 RAPIER task；NULL=未下发
    status_watermark  TEXT NOT NULL DEFAULT '',         -- 平台原始状态，用于增量判定
    content_hash      TEXT NOT NULL DEFAULT '',         -- 归一化内容哈希，用于范围/内容变更判定
    last_seen_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_external_tasks_source_external UNIQUE (source_id, external_id)
);

CREATE INDEX IF NOT EXISTS idx_external_tasks_task_id ON external_tasks(task_id) WHERE task_id IS NOT NULL;

-- 意图终态经验层（R25/P19-1）：worker 结算时由代码确定性写一条 lesson，
-- 不调 LLM、不升级 verification。blocked(多为 LLM 配额故障)不写，避免把
-- 「积分不足」当成可复用经验。一个意图只留一条（重开不覆盖）。
CREATE TABLE IF NOT EXISTS intent_reflections (
    id              BIGSERIAL PRIMARY KEY,
    exploration_id  BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    intent_id       BIGINT NOT NULL,
    phase           TEXT NOT NULL DEFAULT '',
    state           TEXT NOT NULL CHECK (state IN ('done', 'exhausted')),
    lesson          TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_intent_reflection_intent UNIQUE (exploration_id, intent_id)
);

CREATE INDEX IF NOT EXISTS idx_intent_reflections_recent
    ON intent_reflections(exploration_id, id DESC);

-- V2.3.8 终态经验结构化结论：写时按结论文本确定性判定 pass/fail 落库，
-- 空串=未知（存量行与无法判定的教训），读时回退关键词猜测。避免读时猜词漂移。
ALTER TABLE intent_reflections ADD COLUMN IF NOT EXISTS outcome TEXT NOT NULL DEFAULT '';

-- 任务级工作流阶段（V2.3.0）。空=未启用门控，存量任务行为不变；
-- 与 exploration_nodes.payload.phase（方法学手法）正交，故另起一列。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS workflow_phase TEXT NOT NULL DEFAULT '';

-- P1-2 来源知识撤销（V2.3.3）。NULL=未撤销；置位后本任务不再作为来源向
-- 后续任务提供 fact / hint / finding / 执行轨迹，存量关系保留以便恢复。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS knowledge_revoked_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS knowledge_revoke_reason TEXT NOT NULL DEFAULT '';

-- G3 授权时间窗（V2.3.6）。任务绑定的授权有效期（绝对日历时间），NULL=不限。
-- now < authz_window_start 或 now > authz_window_end 时拦截执行类工具、放行写回类工具，
-- 使授权过期/未生效的任务只能收尾落库、不能再发起新的探测。存量任务 NULL=不限，行为不变。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS authz_window_start TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS authz_window_end TIMESTAMPTZ;

-- =====================================================================
-- 控制平面（RAPIER 演进总纲阶段 2；仅 coverage 模式启用）
-- 参考：Cairn/CyberRadix 控制论 + Active SLAM 的状态估计/前沿检测。
-- 双图退为证据账本；Belief/Frontier 是引擎一等状态，对模型只暴露最小投影。
-- 存量兼容：objective_mode 默认 reach，旧任务行为零变化。
-- =====================================================================
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS objective_mode TEXT NOT NULL DEFAULT 'reach';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS frontier_converged_at TIMESTAMPTZ;

-- 信念状态：对目标的系统化认知。四维 key = 资产 × 身份 × 参数维度 × 手法类。
-- verdict=unknown/uncertain 的 cell 构成探索前沿（Frontier 是派生查询，不是独立表）。
CREATE TABLE IF NOT EXISTS belief_cells (
    id               BIGSERIAL PRIMARY KEY,
    exploration_id   BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    task_id          BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    asset_id         BIGINT REFERENCES assets(id) ON DELETE SET NULL,

    identity_role    TEXT NOT NULL DEFAULT 'any',   -- any/anonymous/user/admin
    param_dim        TEXT NOT NULL DEFAULT 'any',   -- any/query/body/header/path
    technique_class  TEXT NOT NULL DEFAULT 'any',   -- any/sqli/ssrf/idor/...（复用 intent phase）

    verdict          TEXT NOT NULL DEFAULT 'unknown',
    confidence       NUMERIC(4,3) NOT NULL DEFAULT 0.000,
    -- 结论成立的条件限定（身份/参数/方法/时间），防「当前身份 403」退化成「接口无法访问」。
    conditions       JSONB NOT NULL DEFAULT '{}'::jsonb,

    -- 工件锚点（沿用证据门控）：非 unknown 的判定应尽量带工件。
    -- 用 needs_proof 而非硬 CHECK：允许 worker 先写判定、后补证据的顺序解耦；
    -- 收敛判据检查 needs_proof——它才是「过早收敛」的工程防线。
    evidence_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    needs_proof      BOOLEAN NOT NULL DEFAULT false,
    updated_by       BIGINT,                          -- intent node id
    last_updated     TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT ck_belief_verdict CHECK (
        verdict IN ('unknown','confirmed','negated','uncertain')
    )
    -- asset_id 可为 NULL（无具体资产的全局 cell）。PostgreSQL 唯一约束里 NULL 互不相等，
    -- 会让「无资产」的同一 cell 写出多条、写回不命中预建 cell。下方用 COALESCE(asset_id,0)
    -- 的表达式唯一索引把 NULL 与 0 视为同一 key，保证幂等收敛。
);
-- 旧库可能已有内联 UNIQUE 约束（同名索引无法直接 DROP），先删约束再建表达式索引。
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname='uq_belief_cell' AND conrelid='belief_cells'::regclass) THEN
        ALTER TABLE belief_cells DROP CONSTRAINT uq_belief_cell;
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS uq_belief_cell
    ON belief_cells(exploration_id, COALESCE(asset_id,0), identity_role, param_dim, technique_class);

-- Frontier 查询索引：只扫未决 cell，不扫全表。
CREATE INDEX IF NOT EXISTS idx_belief_frontier
    ON belief_cells(exploration_id, confidence DESC)
    WHERE verdict IN ('unknown','uncertain');
-- 收敛防线索引：快速找出「已判否但无工件」的 cell。
CREATE INDEX IF NOT EXISTS idx_belief_needs_proof
    ON belief_cells(exploration_id) WHERE needs_proof;
-- belief_cells 用 last_updated 显式维护，不挂 set_updated_at 触发器
-- （该触发器读写 NEW.updated_at，而本表没有该列）。旧库可能已创建过该触发器，必须 DROP。
DROP TRIGGER IF EXISTS trg_belief_cells_upd ON belief_cells;

-- =====================================================================
-- P. 后渗透（post-exploitation）实体与证据工件
-- =====================================================================
-- 口径（见 docs/RAPIER后渗透能力-完整落地方案.md 三条铁律）：
--   P1 平台不自建 C2：本组表只登记外部 adapter 的句柄（c2_ref）与回显工件，
--      不存 listener / implant / beacon / 心跳，也不存任何可执行命令本体；
--   P2 平台做账本 + 收证：四类实体记状态与生命周期，工件从工具侧派生；
--   P3 自述一律 unverified：只有 finding_postex_bindings 绑定、且会话未
--      过期/撤销的工件才能把 finding 升到 verified，模型自述永不升格。
-- 全部幂等（IF NOT EXISTS / ON CONFLICT DO NOTHING），存量库重放零变化。

-- 主机会话：与 HTTP cookie 会话（session_login / session_cookies）正交，
-- 不复用命名空间。parent_session_id 构成会话树——横向拿到新主机时产生子节点，
-- 清理状态沿树传播（见 §P 的 postex_footholds）。
CREATE TABLE IF NOT EXISTS postex_sessions (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    source_intent_id BIGINT,                    -- 血缘：哪个 intent 拿下这个会话
    host TEXT NOT NULL,
    asset_id BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    parent_session_id BIGINT REFERENCES postex_sessions(id) ON DELETE SET NULL,
    user_name TEXT NOT NULL DEFAULT '',
    privilege TEXT NOT NULL DEFAULT 'unknown'
        CHECK (privilege IN ('unknown','user','root','system','service')),
    c2_ref TEXT NOT NULL DEFAULT '',            -- 外部 C2 adapter 句柄，不存连接本身
    state TEXT NOT NULL DEFAULT 'active'
        CHECK (state IN ('active','idle','dead','revoked','expired')),
    last_checkin TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,                     -- 强制 <= authz_window_end（工具层校验）
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_postex_sessions_task ON postex_sessions(task_id, state);
DROP TRIGGER IF EXISTS trg_postex_sessions_upd ON postex_sessions;
CREATE TRIGGER trg_postex_sessions_upd BEFORE UPDATE ON postex_sessions
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 凭据：原文不入库，只存引用与 SHA-256 指纹（明文只在工具调用当时存在）。
CREATE TABLE IF NOT EXISTS postex_credentials (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    source_intent_id BIGINT,
    session_id BIGINT REFERENCES postex_sessions(id) ON DELETE SET NULL,
    kind TEXT NOT NULL CHECK (kind IN ('plaintext','hash','ticket','key','token')),
    scope TEXT NOT NULL DEFAULT '',
    ref TEXT NOT NULL,                          -- 引用，禁止原文
    fingerprint TEXT NOT NULL,                  -- SHA-256(原文)
    used_for_lateral BOOLEAN NOT NULL DEFAULT false,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- 同任务内同一指纹只记一条：避免同一凭据反复转储刷屏。
CREATE UNIQUE INDEX IF NOT EXISTS uq_postex_creds_fp ON postex_credentials(task_id, fingerprint);
DROP TRIGGER IF EXISTS trg_postex_credentials_upd ON postex_credentials;
CREATE TRIGGER trg_postex_credentials_upd BEFORE UPDATE ON postex_credentials
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 立足点/持久化点：G3 时间窗与 Kill Switch 的抓手。
CREATE TABLE IF NOT EXISTS postex_footholds (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    source_intent_id BIGINT,
    session_id BIGINT REFERENCES postex_sessions(id) ON DELETE SET NULL,
    mechanism TEXT NOT NULL,                    -- run_key/scheduled_task/service/systemd/cron/launchd/web_shell/iam_backdoor
    target_host TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ,
    cleanup_state TEXT NOT NULL DEFAULT 'pending'
        CHECK (cleanup_state IN ('pending','cleaned','failed','orphaned')),
    cleanup_ref TEXT NOT NULL DEFAULT '',       -- 外部清理命令引用，不存可执行命令
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- 待清理 + 到期索引：窗口关闭后按此列出待处置清单（只标记，不自动去目标机执行）。
CREATE INDEX IF NOT EXISTS idx_postex_footholds_cleanup
    ON postex_footholds(cleanup_state, expires_at) WHERE cleanup_state = 'pending';
DROP TRIGGER IF EXISTS trg_postex_footholds_upd ON postex_footholds;
CREATE TRIGGER trg_postex_footholds_upd BEFORE UPDATE ON postex_footholds
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 战利品/外带回执：证据口径 = 前后哈希一致 + 接收端确有其物（receipt_hash）。
CREATE TABLE IF NOT EXISTS postex_loot (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    source_intent_id BIGINT,
    session_id BIGINT REFERENCES postex_sessions(id) ON DELETE SET NULL,
    kind TEXT NOT NULL CHECK (kind IN ('file','block','credential_artifact')),
    label TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    sha256_before TEXT NOT NULL,
    sha256_after TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT '',           -- https/doh/dns/icmp/smb
    receipt_hash TEXT NOT NULL DEFAULT '',
    redacted_preview TEXT NOT NULL DEFAULT '',  -- 脱敏前 N 行，入报告只能用这个
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_postex_loot_task ON postex_loot(task_id, created_at DESC);

-- 工件：命令回显 / check-in / 凭据派生 / 外带回执 / 通道开关 / 对抗裁决。
-- body_file 落盘大输出，command_sha256 / output_sha256 绑定哈希，
-- provenance 记 {intent,tool,at,adapter_ref,channel,jitter,...}。
CREATE TABLE IF NOT EXISTS postex_artifacts (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    session_id BIGINT REFERENCES postex_sessions(id) ON DELETE SET NULL,
    kind TEXT NOT NULL CHECK (kind IN
        ('command_output','checkin','credential_derivation','exfil_receipt',
         'channel_open','channel_closed','evasion_verdict')),
    command_sha256 TEXT NOT NULL DEFAULT '',
    output_sha256 TEXT NOT NULL DEFAULT '',
    body_file TEXT NOT NULL DEFAULT '',
    provenance JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_postex_artifacts_task ON postex_artifacts(task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_postex_artifacts_session ON postex_artifacts(session_id);

-- 工件与 finding 的绑定：role=proof/verification 且会话未过期才可升 verified。
CREATE TABLE IF NOT EXISTS finding_postex_bindings (
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    artifact_id BIGINT NOT NULL REFERENCES postex_artifacts(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('proof','verification','supporting','baseline')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (finding_id, artifact_id, role)
);
CREATE INDEX IF NOT EXISTS idx_finding_postex_bindings_artifact ON finding_postex_bindings(artifact_id);

-- 三图显式边（方案 §3.4）：可达性图 can_reach、凭据流图 grants/derived_from、
-- 会话树 spawns。节点 id 指向各自实体表（asset/session/credential/identity），
-- 不是 exploration_nodes——故独立成表，不塞进 exploration_edges 的 5 种 rel CHECK。
-- 方向即语义：can_reach 从会话经通道到资产（可前向扩展），grants 单向（凭据→资产/身份，
-- 禁止无向回放），spawns 从父会话到子会话（清理状态沿树传播）。
CREATE TABLE IF NOT EXISTS postex_edges (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    src_kind TEXT NOT NULL CHECK (src_kind IN ('session','credential','identity','asset')),
    src_id BIGINT NOT NULL,
    rel TEXT NOT NULL CHECK (rel IN ('can_reach','grants','derived_from','spawns')),
    dst_kind TEXT NOT NULL CHECK (dst_kind IN ('session','credential','identity','asset')),
    dst_id BIGINT NOT NULL,
    -- 边的证据锚点：哪条 intent/工件支撑「这条边成立」；无工件的边只能当假设，不进收敛闭集。
    source_intent_id BIGINT,
    artifact_id BIGINT REFERENCES postex_artifacts(id) ON DELETE SET NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, src_kind, src_id, rel, dst_kind, dst_id)
);
CREATE INDEX IF NOT EXISTS idx_postex_edges_src ON postex_edges(task_id, src_kind, src_id, rel);
CREATE INDEX IF NOT EXISTS idx_postex_edges_dst ON postex_edges(task_id, dst_kind, dst_id, rel);

-- =====================================================================
-- P2. Webshell 登记簿：命令执行入口（手工录入 + agent 自动登记双通道）
-- =====================================================================
-- webshell 是「命令执行入口」，与 postex_sessions（主机会话）正交：一个会话可以
-- 由多个 webshell 支撑，一个 webshell 也可能已失效但会话仍在。平台只登记入口
-- URL/路径/类型/口令引用与状态，不存可执行载荷本体、不代为发包——与后渗透
-- 「平台不自建 C2、命令由外部 CLI/MCP/Bash 产生」的纪律一致。
-- 口令字段约定：只填引用/口令名（如 env:RAPIER_TEST_PWD）或简短备注，不填真实凭据；
-- 真实口令由操作者自己保管，页面按此口径提示。
CREATE TABLE IF NOT EXISTS postex_webshells (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    source_intent_id BIGINT,                    -- agent 登记时的血缘 intent（手工录入为 NULL）
    url TEXT NOT NULL,                          -- 完整访问 URL（含参数模板占位，如 ?c=）
    path TEXT NOT NULL DEFAULT '',              -- 目标机文件路径（已知时填）
    shell_type TEXT NOT NULL DEFAULT 'unknown'
        CHECK (shell_type IN ('eval','system','unknown')),
    password_ref TEXT NOT NULL DEFAULT '',      -- 口令引用/备注，不存真实凭据
    state TEXT NOT NULL DEFAULT 'active'
        CHECK (state IN ('active','dead','cleaned','unknown')),
    note TEXT NOT NULL DEFAULT '',
    last_verified_at TIMESTAMPTZ,               -- 最近一次验证可用时间（人工/agent 回填）
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, url)                       -- 同任务同 URL 幂等登记
);
CREATE INDEX IF NOT EXISTS idx_postex_webshells_task ON postex_webshells(task_id, state, created_at DESC);
DROP TRIGGER IF EXISTS trg_postex_webshells_upd ON postex_webshells;
CREATE TRIGGER trg_postex_webshells_upd BEFORE UPDATE ON postex_webshells
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- Q. C2 服务：listener / beacon / task / result
-- =====================================================================
-- 平台自建 listener/implant/beacon 链路（按操作者要求，推翻旧「只做 adapter 收证」口径）。
-- 密钥只存 32 字节主密钥的引用（实际 key 从 settings 读取），beacon token 单次生成。
-- 所有表幂等，存量库重放零变化；与 postex 账本通过 session_id/artifact_id 挂接。

-- listener：一个监听端点，绑定独立派生密钥与心跳 profile。
CREATE TABLE IF NOT EXISTS c2_listeners (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    bind_addr TEXT NOT NULL,                -- 如 0.0.0.0:8443
    profile TEXT NOT NULL DEFAULT '',
    key_ref TEXT NOT NULL,                  -- settings KV 键名或引用，不存明文
    pair_code TEXT NOT NULL DEFAULT '',     -- checkin 配对码（持久化，重启后 listener 仍可用）
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- 旧库幂等补列：pair_code 晚于初版引入（bugfix：重启后 listener 仍可 checkin）。
ALTER TABLE c2_listeners ADD COLUMN IF NOT EXISTS pair_code TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_c2_listeners_task ON c2_listeners(task_id);
DROP TRIGGER IF EXISTS trg_c2_listeners_upd ON c2_listeners;
CREATE TRIGGER trg_c2_listeners_upd BEFORE UPDATE ON c2_listeners
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- beacon：implant  registrations。token 是认证凭据（不回显给前端列表）。
CREATE TABLE IF NOT EXISTS c2_beacons (
    id BIGSERIAL PRIMARY KEY,
    beacon_id TEXT NOT NULL UNIQUE,         -- 对外 id（B-xxxxxxxx）
    listener_id BIGINT NOT NULL REFERENCES c2_listeners(id) ON DELETE CASCADE,
    task_id BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    token_hash TEXT NOT NULL,               -- SHA-256(token)，不存明文
    hostname TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    privilege TEXT NOT NULL DEFAULT '',
    os TEXT NOT NULL DEFAULT '',
    arch TEXT NOT NULL DEFAULT '',
    pid INTEGER NOT NULL DEFAULT 0,
    external_ip TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','dead','killed')),
    last_seq BIGINT NOT NULL DEFAULT 0,
    last_checkin TIMESTAMPTZ,
    next_sleep_ms INTEGER NOT NULL DEFAULT 5000,
    -- 与 postex 账本的挂接：该 beacon 对应的主机会话 id。
    postex_session_id BIGINT REFERENCES postex_sessions(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_c2_beacons_listener ON c2_beacons(listener_id, state);
CREATE INDEX IF NOT EXISTS idx_c2_beacons_task ON c2_beacons(task_id, state);

-- 会话审批（参考 Pojun 的注册即 pending 纪律）：植入体注册后先落 pending，
-- 人工批准才 online。拒绝是终态——之后心跳一律 401，必须重新投递载荷。
-- 幂等迁移：老库的 CHECK 只允许 active/dead/killed，这里重建约束。
ALTER TABLE c2_beacons DROP CONSTRAINT IF EXISTS c2_beacons_state_check;
ALTER TABLE c2_beacons ADD CONSTRAINT c2_beacons_state_check
    CHECK (state IN ('pending','active','dead','killed','rejected'));

-- 审批留痕：谁在什么时候批/拒了哪条会话。审批是人工决策点，必须可审计。
ALTER TABLE c2_beacons ADD COLUMN IF NOT EXISTS approved_by TEXT NOT NULL DEFAULT '';
ALTER TABLE c2_beacons ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ;
ALTER TABLE c2_beacons ADD COLUMN IF NOT EXISTS reject_reason TEXT NOT NULL DEFAULT '';
DROP TRIGGER IF EXISTS trg_c2_beacons_upd ON c2_beacons;
CREATE TRIGGER trg_c2_beacons_upd BEFORE UPDATE ON c2_beacons
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- task：下发给 beacon 的命令。状态机 pending → sent → done/failed/cancelled。
CREATE TABLE IF NOT EXISTS c2_tasks (
    id BIGSERIAL PRIMARY KEY,
    beacon_id TEXT NOT NULL REFERENCES c2_beacons(beacon_id) ON DELETE CASCADE,
    task_id BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    cmd TEXT NOT NULL,
    shell TEXT NOT NULL DEFAULT '',
    timeout_sec INTEGER NOT NULL DEFAULT 120,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','sent','done','failed','cancelled')),
    source_intent_id BIGINT,
    issued_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_c2_tasks_pending ON c2_tasks(beacon_id, state, id) WHERE state='pending';
CREATE INDEX IF NOT EXISTS idx_c2_tasks_task ON c2_tasks(task_id, created_at DESC);
DROP TRIGGER IF EXISTS trg_c2_tasks_upd ON c2_tasks;
CREATE TRIGGER trg_c2_tasks_upd BEFORE UPDATE ON c2_tasks
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- result：beacon 回传的执行结果，含双哈希与工件挂接。
CREATE TABLE IF NOT EXISTS c2_results (
    id BIGSERIAL PRIMARY KEY,
    c2_task_id BIGINT NOT NULL REFERENCES c2_tasks(id) ON DELETE CASCADE,
    beacon_id TEXT NOT NULL REFERENCES c2_beacons(beacon_id) ON DELETE CASCADE,
    exit_code INTEGER NOT NULL DEFAULT 0,
    output_sha256 TEXT NOT NULL,
    output_size INTEGER NOT NULL DEFAULT 0,
    body_file TEXT NOT NULL DEFAULT '',        -- 大输出落盘路径
    duration_ms BIGINT NOT NULL DEFAULT 0,
    hash_verified BOOLEAN NOT NULL DEFAULT false,
    -- 与 postex 工件挂接：结果自动收证成 command_output 工件。
    postex_artifact_id BIGINT REFERENCES postex_artifacts(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_c2_results_task ON c2_results(c2_task_id);

-- =====================================================================
-- R. 治理与举证（v4 增量补齐，可选启用，存量零变化）
-- =====================================================================

-- 授权凭证绑定：学习研究与未授权攻击的区分证据。报告导出时嵌声明+哈希。
CREATE TABLE IF NOT EXISTS task_authorizations (
    id BIGSERIAL PRIMARY KEY,
    task_id TEXT NOT NULL,
    document_ref TEXT NOT NULL,                -- 授权书编号/工单号
    authorizer TEXT NOT NULL DEFAULT '',       -- 授权人
    scope_text TEXT NOT NULL DEFAULT '',       -- 范围描述
    scope_assets TEXT[] NOT NULL DEFAULT '{}', -- 授权目标（域名/IP/CIDR）
    window_start BIGINT NOT NULL DEFAULT 0,    -- unix 秒，0=不限
    window_end BIGINT NOT NULL DEFAULT 0,
    approver_sig TEXT NOT NULL DEFAULT '',     -- 审批签名哈希外部凭证指纹
    auth_hash TEXT NOT NULL DEFAULT '',        -- governance.AuthorizationHash 固化
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_auth_task ON task_authorizations(task_id, id DESC);

-- MCP 工具定义 hash pin：发现后固化 hash，漂移可发现并拒绝。
ALTER TABLE mcp_tools_cache ADD COLUMN IF NOT EXISTS definition_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE mcp_tools_cache ADD COLUMN IF NOT EXISTS pinned_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE mcp_tools_cache ADD COLUMN IF NOT EXISTS drift_detected BOOLEAN NOT NULL DEFAULT false;

-- 平台凭据访问审计（SecretStore 引用化的访问日志）。
CREATE TABLE IF NOT EXISTS secret_access_log (
    id BIGSERIAL PRIMARY KEY,
    ref TEXT NOT NULL,                         -- 凭据引用（非原文）
    action TEXT NOT NULL,                      -- read / rotate / seal / unseal
    actor TEXT NOT NULL DEFAULT '',            -- 操作者/调用方
    ok BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_secret_access_ref ON secret_access_log(ref, created_at DESC);

-- =====================================================================
-- S. 目标注册与绑定（targets / target_tasks）
-- =====================================================================
-- 目标身份与任务→目标绑定关系。端点级基线 diff 已移除；跨任务增量复用
-- 改由 V 段资产树分枝快照承担。

CREATE TABLE IF NOT EXISTS targets (
  id            BIGSERIAL PRIMARY KEY,
  key           TEXT NOT NULL UNIQUE,        -- 稳定目标标识：root_domain / normalized base URL
  display_name  TEXT NOT NULL,
  kind          TEXT NOT NULL DEFAULT 'web' CHECK (kind IN ('web','host','network','cloud','mobile','mixed')),
  scope         JSONB NOT NULL DEFAULT '{}',
  authz_window  JSONB,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_targets_upd ON targets;
CREATE TRIGGER trg_targets_upd BEFORE UPDATE ON targets
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS target_tasks (
  task_id        BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
  target_id      BIGINT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  baseline_version INT NOT NULL DEFAULT 1,
  relation_type  TEXT NOT NULL DEFAULT 'UNCHANGED'
                 CHECK (relation_type IN ('NEW','CHANGED','STALE','UNCHANGED')),
  supersedes     BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
  diff_summary   JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_target_tasks_target ON target_tasks(target_id, baseline_version DESC);

-- =====================================================================
-- T. Finding/报告模板库（issue library，v4 P1，跨任务复用）
-- =====================================================================
-- Dradis Issue Library 范式：一份写好的漏洞描述/修复建议，跨任务复用。
-- 与"四段式自动编排模板"（report/template.go）正交：那是确定性编排，这是可编辑内容。
CREATE TABLE IF NOT EXISTS finding_templates (
    id BIGSERIAL PRIMARY KEY,
    key TEXT NOT NULL UNIQUE,                  -- 稳定标识（如 sqli-generic）
    title TEXT NOT NULL DEFAULT '',
    vulnclass TEXT NOT NULL DEFAULT '',        -- 匹配用的漏洞类别关键字（小写子串）
    description TEXT NOT NULL DEFAULT '',      -- 复用的漏洞描述段落
    impact TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',      -- 复用的修复建议段落
    tags TEXT[] NOT NULL DEFAULT '{}',
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_templates_class ON finding_templates(vulnclass) WHERE enabled;
DROP TRIGGER IF EXISTS trg_finding_templates_upd ON finding_templates;
CREATE TRIGGER trg_finding_templates_upd BEFORE UPDATE ON finding_templates
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- U. 编排 checkpoint 续跑（v4 P1，幂等键 + 已完成步骤账本）
-- =====================================================================
-- 与 transcript/resume（重启恢复整个 intent）互补：本表记录一条串行利用链里
-- 每个原子步骤的完成情况，worker 崩溃后重入时跳过已完成步骤，不重复执行。
-- 借鉴 Temporal Event History 语义，不引集群。
CREATE TABLE IF NOT EXISTS intent_checkpoints (
    id BIGSERIAL PRIMARY KEY,
    intent_id BIGINT NOT NULL,
    task_id BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    step_key TEXT NOT NULL,                -- 稳定幂等键（intent + 步骤语义）
    state TEXT NOT NULL DEFAULT 'done' CHECK (state IN ('pending','done','failed','skipped')),
    result_ref TEXT NOT NULL DEFAULT '',   -- 结果摘要/工件引用
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (intent_id, step_key)
);
CREATE INDEX IF NOT EXISTS idx_intent_ck_task ON intent_checkpoints(task_id, intent_id);
DROP TRIGGER IF EXISTS trg_intent_ck_upd ON intent_checkpoints;
CREATE TRIGGER trg_intent_ck_upd BEFORE UPDATE ON intent_checkpoints
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- V. 资产探索树快照与跨任务增量复用（资产树版基线）
-- =====================================================================
-- 一个目标从入口点探测出的资产像树枝一样展开（root_domain → subdomain/ip →
-- service → endpoint）。这里按「目标 + 分枝」存一份快照：下次同目标从入口
-- 再测时，系统自动比对——树杈结构/指纹没变就继承上轮结论并跳过，变了/新增
-- 才派深测。这是资产分枝级快照：判整条分枝是否值得重跑。
CREATE TABLE IF NOT EXISTS asset_branch_snapshots (
    id             BIGSERIAL PRIMARY KEY,
    target_id      BIGINT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    branch_key     TEXT NOT NULL,            -- 从根到该资产的规范化路径，跨任务稳定
    asset_id       BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    kind           TEXT NOT NULL DEFAULT '', -- root_domain|subdomain|ip|service|app|endpoint
    parent_key     TEXT NOT NULL DEFAULT '',
    fingerprint    TEXT NOT NULL,            -- 子树资产集合 + 结论摘要哈希（归一化）
    child_count    INT NOT NULL DEFAULT 0,
    finding_count  INT NOT NULL DEFAULT 0,   -- 该分枝下挂的发现数（结论摘要的一部分）
    coverage       TEXT NOT NULL DEFAULT 'unknown'
                   CHECK (coverage IN ('unknown','tested','confirmed','negated','stale')),
    valid_until    TIMESTAMPTZ,
    last_task_id   BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    observed_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (target_id, branch_key)
);
CREATE INDEX IF NOT EXISTS idx_abs_target_fp ON asset_branch_snapshots(target_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_abs_target_parent ON asset_branch_snapshots(target_id, parent_key);
CREATE INDEX IF NOT EXISTS idx_abs_fresh ON asset_branch_snapshots(target_id, valid_until) WHERE valid_until IS NOT NULL;
DROP TRIGGER IF EXISTS trg_abs_upd ON asset_branch_snapshots;
CREATE TRIGGER trg_abs_upd BEFORE UPDATE ON asset_branch_snapshots
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 每个任务在一次终态回写里对应一轮资产树快照版本；与 target_tasks 的目标绑定
-- 配套，记录本轮资产分枝 diff 摘要，供 planner 注入与报告继承展示。
CREATE TABLE IF NOT EXISTS task_asset_branch_rounds (
    task_id        BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    target_id      BIGINT REFERENCES targets(id) ON DELETE SET NULL,
    snapshot_round INT NOT NULL DEFAULT 1,
    diff_summary   JSONB NOT NULL DEFAULT '{}',
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_tabr_target ON task_asset_branch_rounds(target_id, snapshot_round DESC);
DROP TRIGGER IF EXISTS trg_tabr_upd ON task_asset_branch_rounds;
CREATE TRIGGER trg_tabr_upd BEFORE UPDATE ON task_asset_branch_rounds
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 审计任务：代码审计工作台的一等对象。
-- 每个任务自带审计说明与源码路径，路径即扫描范围——不再依赖全局白名单登记。
-- conversation_id 绑定该任务的审计会话（agent_key=codeaudit），发现通过会话产出。
CREATE TABLE IF NOT EXISTS audit_tasks (
    id              BIGSERIAL PRIMARY KEY,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',   -- 审计说明：关注点/目标/背景
    source_path     TEXT NOT NULL,              -- 源码目录（绝对路径），即本次审计范围
    backend         TEXT NOT NULL DEFAULT 'builtin'
                    CHECK (backend IN ('builtin','semgrep')),
    status          TEXT NOT NULL DEFAULT 'draft'
                    CHECK (status IN ('draft','running','done','failed')),
    conversation_id BIGINT REFERENCES conversations(id) ON DELETE SET NULL,
    finding_count   INT NOT NULL DEFAULT 0,
    last_run_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- 扫描排除目录（逗号分隔的相对路径）。审计对象的仓库里常混着运行时产物、
-- 测试夹具、依赖副本，它们不是要审计的代码，扫进来只会淹没真正的问题。
ALTER TABLE audit_tasks ADD COLUMN IF NOT EXISTS exclude_dirs TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_audit_tasks_updated ON audit_tasks(updated_at DESC);
DROP TRIGGER IF EXISTS trg_audit_tasks_upd ON audit_tasks;
CREATE TRIGGER trg_audit_tasks_upd BEFORE UPDATE ON audit_tasks
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 审计扫描：一次确定性扫描的账本。扫描不经过模型，结果直接落库，
-- 这样任务页能在没有对话的情况下给出真实进度与计数。
-- status: running 扫描中 / done 完成 / failed 失败（error 记原因）。
CREATE TABLE IF NOT EXISTS audit_scans (
    id             BIGSERIAL PRIMARY KEY,
    audit_task_id  BIGINT NOT NULL REFERENCES audit_tasks(id) ON DELETE CASCADE,
    backend        TEXT NOT NULL DEFAULT 'builtin',
    status         TEXT NOT NULL DEFAULT 'running'
                   CHECK (status IN ('running','done','failed')),
    total          INT NOT NULL DEFAULT 0,
    unique_count   INT NOT NULL DEFAULT 0,
    new_count      INT NOT NULL DEFAULT 0,
    resolved_count INT NOT NULL DEFAULT 0,  -- 本轮消失（上轮有、本轮没命中）的候选数
    skipped        INT NOT NULL DEFAULT 0,
    truncated      BOOLEAN NOT NULL DEFAULT false,
    by_severity    JSONB NOT NULL DEFAULT '{}'::jsonb,
    note           TEXT NOT NULL DEFAULT '',
    error          TEXT NOT NULL DEFAULT '',
    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at    TIMESTAMPTZ,
    -- 扫描进度：后台扫描节流写库，服务重启后据此恢复进度视图。
    -- progress_total=0 表示分母未知（Semgrep 黑盒或还在枚举），前端显示流动条。
    -- progress_phase 与内存 tracker 的阶段一致：preparing/scanning/finalizing/done/failed。
    progress_phase    TEXT NOT NULL DEFAULT '',
    progress_processed INT NOT NULL DEFAULT 0,
    progress_total    INT NOT NULL DEFAULT 0,
    progress_file     TEXT NOT NULL DEFAULT '',
    progress_findings INT NOT NULL DEFAULT 0,
    progress_at       TIMESTAMPTZ
);
-- 存量库升级：老版本没有进度列，逐列幂等补上（schema 每次启动重放）。
ALTER TABLE audit_scans ADD COLUMN IF NOT EXISTS progress_phase TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_scans ADD COLUMN IF NOT EXISTS progress_processed INT NOT NULL DEFAULT 0;
ALTER TABLE audit_scans ADD COLUMN IF NOT EXISTS progress_total INT NOT NULL DEFAULT 0;
ALTER TABLE audit_scans ADD COLUMN IF NOT EXISTS progress_file TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_scans ADD COLUMN IF NOT EXISTS progress_findings INT NOT NULL DEFAULT 0;
ALTER TABLE audit_scans ADD COLUMN IF NOT EXISTS progress_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_audit_scans_task ON audit_scans(audit_task_id, id DESC);

-- 审计候选：静态命中的一等对象。与 findings 完全独立——findings 挂在渗透任务的
-- 探索图上（task_id → tasks），审计任务没有探索图，硬塞只会污染两边语义。
-- fingerprint 由 (rule_id, file, line) 派生，同一位置重复扫描只更新 last_seen。
-- status: open 待复核 / confirmed 确认 / false_positive 误报 / ignored 忽略 / fixed 已修复。
-- 每轮扫描后 last_scan_id 未更新的行即"本轮未复现"，前端据此区分新命中与陈旧命中。
CREATE TABLE IF NOT EXISTS audit_candidates (
    id            BIGSERIAL PRIMARY KEY,
    audit_task_id BIGINT NOT NULL REFERENCES audit_tasks(id) ON DELETE CASCADE,
    last_scan_id  BIGINT REFERENCES audit_scans(id) ON DELETE SET NULL,
    fingerprint   TEXT NOT NULL,
    backend       TEXT NOT NULL DEFAULT 'builtin',
    rule_id       TEXT NOT NULL DEFAULT '',
    title         TEXT NOT NULL DEFAULT '',
    severity      TEXT NOT NULL DEFAULT 'info',
    file          TEXT NOT NULL DEFAULT '',
    line          INT NOT NULL DEFAULT 0,
    symbol        TEXT NOT NULL DEFAULT '',
    snippet       TEXT NOT NULL DEFAULT '',
    cwe           TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open','confirmed','false_positive','ignored','fixed')),
    note          TEXT NOT NULL DEFAULT '',
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (audit_task_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_audit_candidates_task_sev
    ON audit_candidates(audit_task_id, severity, file, line);
CREATE INDEX IF NOT EXISTS idx_audit_candidates_scan ON audit_candidates(last_scan_id);

-- 审计报告：由一个审计任务的候选汇总编排而成的交付物。
-- 与渗透报告的 findings.report 字段不同，审计报告是一等对象：可多次生成、
-- 可人工撰写/编辑、可跨任务汇总，独立成表才有完整 CRUD。
-- source: generated 从候选确定性编排 / manual 人工撰写（含人工改写生成的）。
-- status: draft 草稿 / final 定稿（导出默认只含 final，可在导出时放宽）。
-- candidate_ids 是生成本报告时纳入的候选 id 数组（jsonb），仅作溯源，删除候选不级联。
CREATE TABLE IF NOT EXISTS audit_reports (
    id            BIGSERIAL PRIMARY KEY,
    audit_task_id BIGINT NOT NULL REFERENCES audit_tasks(id) ON DELETE CASCADE,
    title         TEXT NOT NULL DEFAULT '',
    content       TEXT NOT NULL DEFAULT '',
    source        TEXT NOT NULL DEFAULT 'generated'
                  CHECK (source IN ('generated','manual')),
    status        TEXT NOT NULL DEFAULT 'draft'
                  CHECK (status IN ('draft','final')),
    candidate_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_audit_reports_task ON audit_reports(audit_task_id, updated_at DESC);
DROP TRIGGER IF EXISTS trg_audit_reports_upd ON audit_reports;
CREATE TRIGGER trg_audit_reports_upd BEFORE UPDATE ON audit_reports
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- 规则命中计数（成长性 / 规则优化用）
-- =====================================================================
-- 每条规则被匹配命中的累计次数，以及最近一次命中时间。命中包含三种结局：
--   allowed（规则直接放行）/ denied（规则直接拒绝）/ ask（转人工审批，含后续人工结论）。
-- 写入在拦截器落库处（Interceptor.Log / HandleAsk）做一次原子 +1，与裁决行同源。
-- 计数只增不减（重放 schema 不影响），重置需显式调用 ResetInterceptRuleHits。
ALTER TABLE intercept_rules ADD COLUMN IF NOT EXISTS hit_count BIGINT NOT NULL DEFAULT 0;
ALTER TABLE intercept_rules ADD COLUMN IF NOT EXISTS last_hit_at TIMESTAMPTZ;

-- 规则作用工具白名单：JSON 数组，空数组=对所有工具生效。
-- 用途：敏感写入路径规则（match_target=tool_input）只对 Write/Edit/MultiEdit
-- 的目标路径字段生效；作用在 Bash 整条命令上会把「读 /etc/hosts」误判成写配置。
ALTER TABLE intercept_rules ADD COLUMN IF NOT EXISTS match_tools JSONB NOT NULL DEFAULT '[]'::jsonb;
