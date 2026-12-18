// Package db is the PostgreSQL data source for RAPIER (取代旧 graph 单文件 SQLite)。
// 它打开连接、应用 schema、并 seed 内置 agent 与变量目录。
package db

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/config"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // pgx database/sql driver ("pgx")
)

//go:embed schema.sql
var schemaSQL string

const schemaMigrationLockKey int64 = 7337741001

// maxOpenConns 是连接池上限，见 Open 里的说明。取值远低于 PostgreSQL 默认的
// max_connections=100，同时远高于应用自身的嵌套取连接深度（启动期的 schema
// advisory lock 会在持有一条连接的同时让 seedBuiltins 另取连接），不会自锁。
const maxOpenConns = 32

var schemaDeadlockRetryDelays = [...]time.Duration{
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
}

type schemaExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func isPostgresDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

func applySchemaWithRetry(ctx context.Context, execer schemaExecer, sleep func(time.Duration)) error {
	for attempt := 0; ; attempt++ {
		if _, err := execer.ExecContext(ctx, schemaSQL); err != nil {
			if !isPostgresDeadlock(err) || attempt >= len(schemaDeadlockRetryDelays) {
				return err
			}
			sleep(schemaDeadlockRetryDelays[attempt])
			continue
		}
		return nil
	}
}

// withSchemaMigrationLock pins the session-level lock to one checked-out
// connection. Running pg_advisory_lock through *sql.DB is incorrect because a
// later schema or unlock call may use a different pooled PostgreSQL session.
func withSchemaMigrationLock(ctx context.Context, sqlDB *sql.DB, action func(*sql.Conn) error) (err error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}
	defer func() {
		if _, unlockErr := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, schemaMigrationLockKey); unlockErr != nil && err == nil {
			err = fmt.Errorf("advisory unlock: %w", unlockErr)
		}
	}()
	return action(conn)
}

// coordinateWithSchemaMigration makes long, multi-table archive transactions
// mutually exclusive with startup DDL while allowing ordinary runtime queries
// to continue normally.
func coordinateWithSchemaMigration(tx *sql.Tx) error {
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("coordinate with schema migration: %w", err)
	}
	return nil
}

// DSN resolves the PostgreSQL connection string and reports where it came from.
// Precedence: env RAPIER_PG_DSN > config file (config.json). There is no
// built-in default — it errors if neither source is configured.
func DSN() (dsn, source string, err error) {
	return config.PostgresDSN()
}

// DB wraps the shared *sql.DB. PG handles its own connection pool + concurrency
// (MVCC), so unlike the old SQLite store there is no process-wide write mutex.
//
// P19-12: migrateDB is non-nil only in split-role mode (RAPIER_PG_MIGRATE_DSN
// set). It carries a DDL-capable connection used exclusively by startup schema
// application and the four Ensure*Table calls. Runtime queries — including all
// DML and seedBuiltins — continue to use the embedded runtime pool, so the
// application role needs no DDL/CREATEDB rights. In legacy single-role mode it
// is nil and every operation uses the embedded pool exactly as before.
type DB struct {
	*sql.DB
	migrateDB *sql.DB
}

// migrationPool returns the pool used for DDL. Callers must never run ordinary
// queries on it: it may be a short-lived, small, DDL-only connection.
func (d *DB) migrationPool() *sql.DB {
	if d != nil && d.migrateDB != nil {
		return d.migrateDB
	}
	return d.DB
}

// SplitRole reports whether this DB was opened with a separate migration role.
func (d *DB) SplitRole() bool { return d != nil && d.migrateDB != nil }

// Close closes both the runtime pool and (when present) the migration pool.
func (d *DB) Close() error {
	if d == nil || d.DB == nil {
		return nil
	}
	var first error
	if d.migrateDB != nil {
		first = d.migrateDB.Close()
	}
	if err := d.DB.Close(); first == nil {
		first = err
	}
	return first
}

// ensureDatabase connects to the postgres system database and creates the target
// database if it does not exist. dsn must be a postgres:// URL.
func ensureDatabase(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil // unparseable DSN — let the normal Open fail with a clear error
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" || dbName == "postgres" {
		return nil
	}
	// dbName 来自 DSN 的 URL path，会被拼进 CREATE DATABASE 的带引号标识符。
	// 标准 SQL 里标识符内的 " 必须翻倍转义；不处理则可闭合引号注入后续 DDL
	// （迁移连接常是高权限角色）。同时拒绝 NUL 等控制字符。
	if strings.ContainsRune(dbName, 0) {
		return fmt.Errorf("数据库名含非法字符")
	}
	quotedName := `"` + strings.ReplaceAll(dbName, `"`, `""`) + `"`
	// connect to the postgres maintenance database instead
	adminDSN := *u
	adminDSN.Path = "/postgres"
	admin, err := sql.Open("pgx", adminDSN.String())
	if err != nil {
		return nil // best-effort; let Open surface the real error
	}
	defer admin.Close()
	if err := admin.Ping(); err != nil {
		return nil
	}
	var exists bool
	_ = admin.QueryRow(`SELECT true FROM pg_database WHERE datname=$1`, dbName).Scan(&exists)
	if !exists {
		if _, err := admin.Exec(`CREATE DATABASE ` + quotedName); err != nil {
			return fmt.Errorf("create database %q: %w", dbName, err)
		}
	}
	return nil
}

// Open connects, applies the schema (idempotent), and seeds builtin rows.
// When RAPIER_PG_MIGRATE_DSN is set, schema DDL runs on that (DDL-capable)
// connection and the runtime DSN is used only for DML/reads. Otherwise the
// historic single-role behaviour is unchanged.
func Open(dsn string) (*DB, error) {
	migrateDSN, migrateSource := config.PostgresMigrateDSN()
	return openWithMigration(dsn, migrateDSN, migrateSource)
}

func openWithMigration(dsn, migrateDSN, migrateSource string) (*DB, error) {
	legacy := strings.TrimSpace(migrateDSN) == ""
	ddlDSN := dsn
	if !legacy {
		if err := sameDatabase(dsn, migrateDSN); err != nil {
			return nil, err
		}
		ddlDSN = migrateDSN
		log.Printf("[pg] 迁移角色已启用（%s）；DDL 走迁移连接，运行 DSN 仅用于 DML", migrateSource)
	}
	// CREATE DATABASE needs CREATEDB; a least-privilege runtime role cannot do
	// it, so it always goes through the DDL role (which may equal runtime in legacy mode).
	if err := ensureDatabase(ddlDSN); err != nil {
		return nil, err
	}

	var migrateSQL *sql.DB
	if !legacy {
		var err error
		migrateSQL, err = sql.Open("pgx", migrateDSN)
		if err != nil {
			return nil, err
		}
		migrateSQL.SetMaxOpenConns(2)
		migrateSQL.SetMaxIdleConns(1)
		migrateSQL.SetConnMaxLifetime(30 * time.Minute)
		if err := migrateSQL.Ping(); err != nil {
			migrateSQL.Close()
			return nil, fmt.Errorf("ping migration postgres (%s): %w", config.Redact(migrateDSN), err)
		}
	}

	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		if migrateSQL != nil {
			migrateSQL.Close()
		}
		return nil, err
	}
	// database/sql 默认不限制连接数：池里没有空闲连接时会无条件新建，一路顶到
	// PostgreSQL 的 max_connections（默认 100）才被拒，于是高峰期的查询拿到的是
	// `FATAL: sorry, too many clients already` 这种**错误**。封顶之后超额查询改为
	// 排队等待空闲连接——同样的负载下变成变慢而不是报错，调用方不必再去区分
	// "读不到"和"没有"。maxOpenConns 要留出余量给 psql / reset-password.sh 以及
	// 可能并存的其他实例；若 max_connections 调低过，这里也要跟着往下调。
	sqlDB.SetMaxOpenConns(maxOpenConns)
	sqlDB.SetMaxIdleConns(maxOpenConns)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		if migrateSQL != nil {
			migrateSQL.Close()
		}
		return nil, fmt.Errorf("ping postgres (%s): %w", config.Redact(dsn), err)
	}
	d := &DB{DB: sqlDB, migrateDB: migrateSQL}
	// pgx runs multi-statement Exec via the simple protocol when there are no args.
	// Keep the dedicated lock connection checked out until schema DDL finishes so
	// concurrent instances cannot initialize out of order. In split mode this is
	// the migration connection; seedBuiltins is DML and always uses the runtime
	// pool (a least-privilege role can INSERT but cannot CREATE TABLE).
	err = withSchemaMigrationLock(context.Background(), d.migrationPool(), func(conn *sql.Conn) error {
		return applySchemaWithRetry(context.Background(), conn, time.Sleep)
	})
	if err == nil {
		err = d.seedBuiltins()
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// sameDatabase guards the most dangerous split-mode misconfiguration: two
// roles pointing at different hosts or databases, which would apply schema to
// one database while the application reads another.
func sameDatabase(runtimeDSN, migrateDSN string) error {
	run, runErr := url.Parse(runtimeDSN)
	mig, migErr := url.Parse(migrateDSN)
	if runErr != nil || strings.TrimPrefix(run.Path, "/") == "" {
		return fmt.Errorf("运行 DSN 无法解析出库名：%v", runErr)
	}
	if migErr != nil || strings.TrimPrefix(mig.Path, "/") == "" {
		return fmt.Errorf("迁移 DSN 无法解析出库名：%v", migErr)
	}
	if !strings.EqualFold(run.Hostname(), mig.Hostname()) ||
		run.Port() != mig.Port() ||
		strings.TrimPrefix(run.Path, "/") != strings.TrimPrefix(mig.Path, "/") {
		return fmt.Errorf("迁移 DSN 与运行 DSN 指向不同库（迁移=%s%s%s，运行=%s%s%s）；拒绝启动",
			mig.Hostname(), mig.Port(), mig.Path, run.Hostname(), run.Port(), run.Path)
	}
	return nil
}

// builtinAgent describes one of the fixed agents and its prompt-variable catalog.
type builtinAgent struct {
	key, name, role, desc string
	vars                  []promptVar
	interactiveShell      bool // 建行时的默认交互式 shell 开关；ON CONFLICT 不覆盖用户后续手动开关
	runSeconds            *int // 建行时的单次 run 墙钟上限(秒)；nil=用种子默认(1200)，0=不限时
}

type promptVar struct{ name, desc, example, source string }

// intp 返回 v 的指针，用于给 builtinAgent 可选字段(如 runSeconds)显式取值。
func intp(v int) *int { return &v }

// builtinAgents mirrors docs §5(a). 内置工具不入库；这里只 seed agent + 变量目录。
// 注：planner/worker/mainagent/auto 的交互式 shell 默认由下方 interactive_shell_default_v1
// 块统一置 true（尊重后续 toggle）；这里的 interactiveShell 只给需要「建行即默认开」的新 agent。
var builtinAgents = []builtinAgent{
	{"goals", "目标拆解", "goals", "把渗透任务目标拆解成若干独立、可验证的子目标。", []promptVar{
		{"EngagementDescription", "任务描述（测试对象/背景）", "测试 example.com 站点", "exploration"},
		// Now 是全局 runtime 变量(见 server.globalPromptVars),不再在各 agent 目录里
		// 重复定义,否则 withGlobalVars 追加时会与全局项撞名。
	}, false, nil},
	{"planner", "规划", "planner", "读取态势、判定目标，只在确有未覆盖的新方向时补充探索意图（每任务一个规划循环）。", []promptVar{
		{"Goal", "任务总目标", "拿下 example.com 的管理员权限", "exploration"},
		{"AssetSummary", "资产计数/类型分布摘要(可选)", "domain:3 ip:5 site:2", "distilled"},
	}, false, nil},
	{"mainagent", "主", "main", "人机接口：观察进展，把人的意图落成 hint 或高优先级意图。", []promptVar{
		{"Goal", "当前任务目标", "拿下 example.com 的管理员权限", "exploration"},
		{"AssetSummary", "开局态势摘要(可选)", "domain:3 ip:5", "distilled"},
		{"FindingsSummary", "已确认漏洞摘要(可选)", "high:1 medium:2", "distilled"},
	}, false, nil},
	{"worker", "执行", "worker", "领取一条意图执行，把发现的事实/漏洞写回知识图谱后停止。", []promptVar{
		{"ProxyAddr", "记录代理地址(驱动 if 双文案)", "127.0.0.1:8080", "runtime"},
		{"WorkerName", "worker 自我标识(可选)", "worker-1", "runtime"},
	}, false, nil},
	// Auto:内置「平台操作」agent。不参与渗透编排循环,经对话页驱动,用工具操作平台。
	{"auto", "Auto", "assistant", "平台操作助手：用工具管理任务(建/看/暂停/给提示)与资产，并可创建/修改 skill、自定义工具、MCP。", nil, false, nil},
	// 渗透测试:内置「独立渗透」agent。经对话页驱动,一人从侦察到收尾走完整条渗透链,自己规划自己执行自己验证。默认开启交互式 shell。
	{"pentest", "渗透测试", "assistant", "独立渗透 agent：一人从侦察→找攻击面→深入利用→验证→收尾走完整条链，自己规划、自己执行、自己对抗式验证。", nil, true, intp(0)},
	// 白盒审计:内置「源码审计」agent。经对话页驱动,只读白名单源码目录,产出带
	// 文件/行号的结构化候选清单;命中不是漏洞结论,上报仍走 report_finding 闸门。
	{"codeaudit", "源码审计", "assistant", "白盒源码审计 agent：扫描管理员登记的源码目录/diff，产出带文件与行号的静态候选；不替漏洞判定，不把候选写成已确认，上报走 report_finding 闸门。", nil, false, nil},
}

// seedBuiltins inserts the fixed built-in agents and their variable catalog (idempotent).
func (d *DB) seedBuiltins() error {
	for _, a := range builtinAgents {
		var agentID int64
		err := d.QueryRow(`
INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
VALUES ($1, $2, NULLIF($3,''), $4, true, true, $5, COALESCE($6, 1200))
ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description
RETURNING id`, a.key, a.name, a.desc, a.role, a.interactiveShell, a.runSeconds).Scan(&agentID)
		if err != nil {
			return fmt.Errorf("agent %s: %w", a.key, err)
		}
		for _, v := range a.vars {
			if _, err := d.Exec(`
INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (agent_id, var_name) DO UPDATE
  SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source`,
				agentID, v.name, v.desc, v.example, v.source); err != nil {
				return fmt.Errorf("agent %s var %s: %w", a.key, v.name, err)
			}
		}
	}
	// builtinAgents 是内置 agent 的唯一真源：代码里已删掉的 key 若在库里仍留着
	// builtin=true，它会以"内置"身份出现在 agent 列表，且用户删不掉——删除接口只放行
	// builtin=false（见 DeleteAgent）。旧库不会自然愈合（ON CONFLICT 只更新不删行），
	// 所以这里按清单做一次声明式清理；agent_prompts / vars 均为 ON DELETE CASCADE。
	if len(builtinAgents) > 0 {
		builtinKeys := make([]string, 0, len(builtinAgents))
		for _, a := range builtinAgents {
			builtinKeys = append(builtinKeys, a.key)
		}
		if _, err := d.Exec(`DELETE FROM agents WHERE builtin AND key <> ALL(string_to_array($1, ','))`,
			strings.Join(builtinKeys, ",")); err != nil {
			return fmt.Errorf("cleanup removed builtin agents: %w", err)
		}
	}
	// Drop catalog entries for variables that were renamed, so the white-list no
	// longer advertises a name templates can't resolve (EngagementTitle→Description).
	// 'Now' 从各 agent 目录提升为全局 runtime 变量后,旧库里 goals 仍残留一条 'Now'
	// 会与全局项撞名(前端变量列表 key 重复);一并清掉。
	if _, err := d.Exec(`DELETE FROM agent_prompt_vars WHERE var_name IN ('EngagementTitle', 'CoverageGaps', 'Now')`); err != nil {
		return fmt.Errorf("cleanup renamed vars: %w", err)
	}
	// Default-on interactive_shell for the runtime agents (planner/worker/mainagent/auto)
	// ONCE — respects a later user toggle-off (guarded by a settings flag). goals(one-shot
	// decomposer) stays off. Runs after the column exists (schema applied before seed).
	if v, _, _ := d.GetSetting("interactive_shell_default_v1"); v != "true" {
		if _, err := d.Exec(`UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker','mainagent','auto')`); err != nil {
			return fmt.Errorf("seed interactive_shell defaults: %w", err)
		}
		_ = d.SetSetting("interactive_shell_default_v1", "true")
	}
	// Seed the built-in browser (Playwright) MCP once — DISABLED by default (用户
	// 需要时自行启用), no proxy by default. The traffic-capture toggle injects/strips
	// the recording proxy + CA at runtime (server.Manager.syncBrowserMCPProxy).
	// Insert only if absent so we never clobber user edits (args/env/enabled/
	// visibility) on restart.
	if _, err := d.Exec(`
INSERT INTO mcp_servers(name, transport, command, args, env, enabled)
VALUES ('browser', 'stdio', 'npx', $1, '{}', false)
ON CONFLICT (name) DO NOTHING`,
		`["@playwright/mcp","--headless"]`); err != nil {
		return fmt.Errorf("seed browser mcp: %w", err)
	}
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		return fmt.Errorf("seed skill visibility: %w", err)
	}
	if err := d.seedDefaultInterceptRules(); err != nil {
		return fmt.Errorf("seed intercept rules: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV2(); err != nil {
		return fmt.Errorf("seed intercept rules v2: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV3(); err != nil {
		return fmt.Errorf("seed intercept rules v3: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV4(); err != nil {
		return fmt.Errorf("seed intercept rules v4: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV5(); err != nil {
		return fmt.Errorf("seed intercept rules v5: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV6(); err != nil {
		return fmt.Errorf("seed intercept rules v6: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV7(); err != nil {
		return fmt.Errorf("seed intercept rules v7: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV8(); err != nil {
		return fmt.Errorf("seed intercept rules v8: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV9(); err != nil {
		return fmt.Errorf("seed intercept rules v9: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV10(); err != nil {
		return fmt.Errorf("seed intercept rules v10: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV11(); err != nil {
		return fmt.Errorf("seed intercept rules v11: %w", err)
	}
	if err := d.seedDefaultAssetInterceptRules(); err != nil {
		return fmt.Errorf("seed asset intercept rules: %w", err)
	}
	return nil
}

// seedDefaultAssetInterceptRules inserts the built-in asset blocklist (fuzzy
// domain matches for government / education sites) once on first startup. Gated
// by a settings flag so a user's later disable/delete is never resurrected on
// restart — same policy as the intercept-rule seed.
func (d *DB) seedDefaultAssetInterceptRules() error {
	if v, _, _ := d.GetSetting("asset_intercept_default_rules_v1"); v == "done" {
		return nil
	}
	rules := []struct {
		kind    string
		pattern string
		note    string
	}{
		{"fuzzy_domain", ".gov", "[内置] 政府网站 (.gov)"},
		{"fuzzy_domain", ".gov.cn", "[内置] 政府网站 (.gov.cn)"},
		{"fuzzy_domain", ".edu", "[内置] 教育网站 (.edu)"},
		{"fuzzy_domain", ".edu.cn", "[内置] 教育网站 (.edu.cn)"},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (true, $1, $2, $3, true)
ON CONFLICT DO NOTHING`, r.kind, r.pattern, r.note); err != nil {
			return fmt.Errorf("asset rule %q: %w", r.pattern, err)
		}
	}
	return d.SetSetting("asset_intercept_default_rules_v1", "done")
}

// builtinSkillVisibility maps a shipped skill's directory name → the built-in
// agent keys that should see it by default. The skill FILES themselves live on the
// filesystem (SkillDir, loaded by norma at runtime); DB only carries this visibility
// binding. Skills omitted here (e.g. playwright-cli) ship invisible by
// default — the user turns them on per-agent when needed.
var builtinSkillVisibility = map[string][]string{
	// 默认关联: auto, pentest, worker（1 个）
	"api-recon": {"auto", "pentest", "worker"},
	// Web 漏洞分类思路库：测试时按分类索引查用（本质结构→发现→最小验证→误报排除），
	// 只收测试知识，不含学习/研究方法论。pentest 独立跑时可直接查。
	// 默认关联: pentest（1 个）
	"web-vuln-intel": {"pentest"},
	// 默认关联: mainagent, worker（1 个）
	"yakit": {"mainagent", "worker"},
	// 业务画像：planner 开局做业务分析、worker 按业务语义选测点，两边都要能加载；
	// pentest 独立跑全流程时同样需要它。
	// 默认关联: pentest, planner, worker（1 个）
	"business-risk-profiling": {"pentest", "planner", "worker"},
	// 收录门禁：planner 派收口意图、worker 上报前判该不该收、pentest 独立跑时同样需要；
	// 蒸馏自 pentest-best Phase 3 验收标准（2026-11-28 R19）。
	// 默认关联: pentest, planner, worker（1 个）
	"src-acceptance-gate": {"pentest", "planner", "worker"},
	// 跨引擎公开情报检索：挖最新漏洞资讯/CVE、核实安全传言、多源交叉验证。
	// 四角色都需要查公开资料（规划态势、执行中找 PoC、对话中调研、独立跑全流程）；
	// 与 asset-mapping 的目标测绘互补，前者查公开网页、后者测目标资产。
	// 蒸馏自 SkillHub multi-search-engine v3.0.4（2026-12-01 R27）。
	// 默认关联: mainagent, planner, worker, pentest（1 个）
	"multi-search-engine": {"mainagent", "planner", "worker", "pentest"},
	// 默认关联: pentest, worker（23 个）
	"401-403-bypass-techniques":             {"pentest", "worker"},
	"active-directory-acl-abuse":            {"pentest", "worker"},
	"active-directory-certificate-services": {"pentest", "worker"},
	"active-directory-kerberos-attacks":     {"pentest", "worker"},
	"ai-ml-security":                        {"pentest", "worker"},
	"android-pentesting-tricks":             {"pentest", "worker"},
	"anti-debugging-techniques":             {"pentest", "worker"},
	"arbitrary-write-to-rce":                {"pentest", "worker"},
	"authbypass-authentication-flaws":       {"pentest", "worker"},
	"binary-protection-bypass":              {"pentest", "worker"},
	"browser-exploitation-v8":               {"pentest", "worker"},
	"business-logic-vulnerabilities":        {"pentest", "worker"},
	"classical-cipher-analysis":             {"pentest", "worker"},
	"clickjacking":                          {"pentest", "worker"},
	"cmdi-command-injection":                {"pentest", "worker"},
	"code-obfuscation-deobfuscation":        {"pentest", "worker"},
	"container-escape-techniques":           {"pentest", "worker"},
	"cors-cross-origin-misconfiguration":    {"pentest", "worker"},
	"crlf-injection":                        {"pentest", "worker"},
	"csp-bypass-advanced":                   {"pentest", "worker"},
	"csrf-cross-site-request-forgery":       {"pentest", "worker"},
	"csv-formula-injection":                 {"pentest", "worker"},
	"ssi-ldap-xpath-injection":              {"pentest", "worker"},
	// 默认关联: worker（69 个）
	"dangling-markup-injection":           {"worker"},
	"defi-attack-patterns":                {"worker"},
	"dependency-confusion":                {"worker"},
	"deserialization-insecure":            {"worker"},
	"dns-rebinding-attacks":               {"worker"},
	"email-header-injection":              {"worker"},
	"expression-language-injection":       {"worker"},
	"format-string-exploitation":          {"worker"},
	"ghost-bits-cast-attack":              {"worker"},
	"graphql-and-hidden-parameters":       {"worker"},
	"hash-attack-techniques":              {"worker"},
	"heap-exploitation":                   {"worker"},
	"http-host-header-attacks":            {"worker"},
	"http-parameter-pollution":            {"worker"},
	"http2-specific-attacks":              {"worker"},
	"idor-broken-object-authorization":    {"worker"},
	"insecure-source-code-management":     {"worker"},
	"ios-pentesting-tricks":               {"worker"},
	"jndi-injection":                      {"worker"},
	"jwt-oauth-token-attacks":             {"worker"},
	"kernel-exploitation":                 {"worker"},
	"kubernetes-pentesting":               {"worker"},
	"lattice-crypto-attacks":              {"worker"},
	"linux-lateral-movement":              {"worker"},
	"linux-privilege-escalation":          {"worker"},
	"linux-security-bypass":               {"worker"},
	"llm-prompt-injection":                {"worker"},
	"macos-process-injection":             {"worker"},
	"macos-security-bypass":               {"worker"},
	"memory-forensics-volatility":         {"worker"},
	"mobile-ssl-pinning-bypass":           {"worker"},
	"network-protocol-attacks":            {"worker"},
	"nosql-injection":                     {"worker"},
	"ntlm-relay-coercion":                 {"worker"},
	"open-redirect":                       {"worker"},
	"path-traversal-lfi":                  {"worker"},
	"prototype-pollution":                 {"worker"},
	"race-condition":                      {"worker"},
	"recon-and-methodology":               {"worker"},
	"request-smuggling":                   {"worker"},
	"reverse-shell-techniques":            {"worker"},
	"rsa-attack-techniques":               {"worker"},
	"saml-sso-assertion-attacks":          {"worker"},
	"sandbox-escape-techniques":           {"worker"},
	"smart-contract-vulnerabilities":      {"worker"},
	"sqli-sql-injection":                  {"worker"},
	"ssrf-server-side-request-forgery":    {"worker"},
	"ssti-server-side-template-injection": {"worker"},
	"stack-overflow-and-rop":              {"worker"},
	"steganography-techniques":            {"worker"},
	"subdomain-takeover":                  {"worker"},
	"symbolic-execution-tools":            {"worker"},
	"symmetric-cipher-attacks":            {"worker"},
	"traffic-analysis-pcap":               {"worker"},
	"tunneling-and-pivoting":              {"worker"},
	"type-juggling":                       {"worker"},
	"unauthorized-access-common-services": {"worker"},
	"upload-insecure-files":               {"worker"},
	"vm-and-bytecode-reverse":             {"worker"},
	"waf-bypass-techniques":               {"worker"},
	"web-cache-deception":                 {"worker"},
	"websocket-security":                  {"worker"},
	"windows-av-evasion":                  {"worker"},
	"windows-lateral-movement":            {"worker"},
	"windows-privilege-escalation":        {"worker"},
	"xslt-injection":                      {"worker"},
	"xss-cross-site-scripting":            {"worker"},
	"xxe-xml-external-entity":             {"worker"},
	// 域级技能（2026-12-01 从 ARTEX 二开分支的 141 个领域技能蒸馏而来）：都是"遇到
	// 具体产品/协议/固件才会进入"的手法，属长尾，默认只给执行角色，不给 planner
	// 决策层；例外是资产测绘——planner 铺面时要用它。
	// 默认关联: pentest, worker（8 个）
	"c2-and-exfiltration":               {"pentest", "worker"},
	"cloud-metadata-and-iam-attacks":    {"pentest", "worker"},
	"database-service-exploitation":     {"pentest", "worker"},
	"enterprise-appliance-attacks":      {"pentest", "worker"},
	"ics-ot-and-embedded-attacks":       {"pentest", "worker"},
	"supply-chain-and-pipeline-attacks": {"pentest", "worker"},
	"windows-evasion-internals":         {"pentest", "worker"},
	"wireless-and-social-engineering":   {"pentest", "worker"},
	// 默认关联: pentest, planner, worker（1 个）
	"asset-mapping-toolchain": {"pentest", "planner", "worker"},
}

// seedBuiltinSkillVisibility binds the shipped built-in skills to their default
// agents. Insert-if-absent (ON CONFLICT DO NOTHING) so a user's later toggle-off is
// never resurrected on restart — matches the browser-MCP / intercept-rule seed policy.
func (d *DB) seedBuiltinSkillVisibility() error {
	for skillName, agentKeys := range builtinSkillVisibility {
		for _, key := range agentKeys {
			if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
				return fmt.Errorf("skill %s → agent %s: %w", skillName, key, err)
			}
		}
	}
	return nil
}

// seedDefaultInterceptRules inserts built-in safety intercept rules once on
// first startup. The seed is gated by a settings flag so user edits (disable,
// delete, re-order) are never overwritten on subsequent restarts.
func (d *DB) seedDefaultInterceptRules() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v1"); v == "done" {
		return nil
	}
	type rule struct {
		name     string
		target   string // tool_name | tool_input
		typ      string // string | regex
		pattern  string
		action   string
		message  string
		priority int
	}
	rules := []rule{
		// ── 系统破坏性命令 (priority 100) ──────────────────────────────────
		{
			name:     "[内置] 递归强制删除 rm -rf",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`,
			action:   "ask", // rm -rf 可能是清理自身产物；系统目录删除由 rule#2(deny) 精确覆盖
			message:  "递归强制删除（rm -rf / rm --recursive），转人工判断是否为产物清理",
			priority: 100,
		},
		{
			name:     "[内置] 删除系统关键目录",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`,
			action:   "deny",
			message:  "禁止删除系统关键路径",
			priority: 100,
		},
		{
			name:     "[内置] 磁盘格式化 mkfs",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bmkfs\b`,
			action:   "deny",
			message:  "禁止格式化磁盘（mkfs）",
			priority: 100,
		},
		{
			name:     "[内置] 覆写磁盘设备 dd",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
			action:   "deny",
			message:  "禁止使用 dd 覆写磁盘设备",
			priority: 100,
		},
		{
			name:     "[内置] Fork 炸弹",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `:\(\)\s*\{[^}]*:\|:`,
			action:   "deny",
			message:  "禁止执行 Fork 炸弹",
			priority: 100,
		},
		{
			name:     "[内置] 关机 / 重启",
			target:   "tool_input",
			typ:      "regex",
			pattern:  shutdownCommandPositionRe, // 命令位置匹配，避免 /cgi-bin/reboot.cgi 字符串误伤
			action:   "deny",
			message:  "禁止执行关机或重启命令",
			priority: 100,
		},
		{
			name:     "[内置] 杀死全部进程",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`,
			action:   "deny",
			message:  "禁止 kill -9 -1 或 killall -9（杀死所有进程）",
			priority: 100,
		},
		{
			name:     "[内置] 磁盘擦除 shred / wipe",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
			action:   "deny",
			message:  "禁止对磁盘设备执行 shred/wipe 擦除",
			priority: 100,
		},
		{
			name:     "[内置] 清空防火墙规则",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`,
			action:   "deny",
			message:  "禁止清空防火墙规则（iptables -F / nft flush）",
			priority: 100,
		},
		// ── 数据库破坏性操作 (priority 90) ─────────────────────────────────
		{
			name:     "[内置] SQL DROP DATABASE / TABLE / SCHEMA",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
			action:   "deny",
			message:  "禁止执行 DROP 操作，可能不可逆地销毁数据库对象",
			priority: 90,
		},
		{
			name:     "[内置] SQL TRUNCATE",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`,
			action:   "deny",
			message:  "禁止执行 TRUNCATE，可能清空数据表所有数据",
			priority: 90,
		},
		{
			name:     "[内置] MongoDB drop / dropDatabase",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`,
			action:   "deny",
			message:  "禁止执行 MongoDB drop 操作",
			priority: 90,
		},
		{
			name:     "[内置] Redis FLUSHALL / FLUSHDB",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\b(?:FLUSHALL|FLUSHDB)\b`,
			action:   "deny",
			message:  "禁止执行 Redis FLUSHALL / FLUSHDB，可能清空全部缓存数据",
			priority: 90,
		},
		// ── HTTP 破坏性请求 (priority 80) ──────────────────────────────────
		// Agent 发送 DELETE 请求的三种常见方式：
		//   1. curl -X DELETE / --request DELETE（Bash 工具直接执行或写入脚本）
		//   2. Python HTTP 客户端 .delete() 方法
		//   3. JS/通用脚本里的 method: 'DELETE' / method="DELETE"
		{
			name:     "[内置] curl / wget 发送 DELETE 请求",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`,
			action:   "deny",
			message:  "禁止通过 curl/wget 发送 HTTP DELETE 请求，可能删除目标系统数据",
			priority: 80,
		},
		{
			name:     "[内置] Python HTTP 客户端 DELETE（requests/httpx/aiohttp）",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`,
			action:   "deny",
			message:  "禁止使用 Python HTTP 客户端发送 DELETE 请求",
			priority: 80,
		},
		{
			name:     "[内置] 脚本中声明 HTTP DELETE 方法（JS/通用）",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`,
			action:   "deny",
			message:  "禁止在脚本中声明并发送 HTTP DELETE 请求",
			priority: 80,
		},
		{
			name:     "[内置] 批量清空 / 清除接口路径",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
			action:   "deny",
			message:  "禁止调用批量清空或销毁类接口（/clear /wipe /flush /purge 等）",
			priority: 80,
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v1", "done")
}

// seedDefaultInterceptRulesV2 migrates the two safety patterns that used to be
// hard-coded in guard.go (destructive shell + data-exfil pipe) into ordinary
// intercept rules. Gated by its own flag so it also lands on DBs that already ran
// v1. Unlike the old guard.go floor, these are plain [内置] rules — the user can
// disable or delete them. The exfil rule ships DISABLED by default (its
// curl/wget/nc pipe pattern mis-fires on legitimate CTF/pentest reverse-shell and
// data-transfer pipes); enable it manually when exfil gating is actually wanted.
func (d *DB) seedDefaultInterceptRulesV2() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v2"); v == "done" {
		return nil
	}
	rules := []struct {
		name     string
		pattern  string
		action   string
		message  string
		enabled  bool
		priority int
	}{
		{
			name:     "[内置] 破坏性系统命令",
			pattern:  `(?i)\b(?:rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|>\s*/dev/sd)`, // 关机重启交给 rule#6 的命令位置正则
			action:   "deny",
			message:  "破坏性命令被拒绝（rm -rf / / mkfs / dd / fork bomb / 关机重启 / 覆写磁盘设备）",
			enabled:  true,
			priority: 100,
		},
		{
			name:     "[内置] 数据外泄管道",
			pattern:  `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`,
			action:   "deny",
			message:  "疑似数据外泄管道被拒绝（命令输出经 curl/wget/nc 外传）",
			enabled:  false,
			priority: 80,
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, $2, $3, 'tool_input', 'regex', $4, $5, $6, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.enabled, r.priority, r.pattern, r.action, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v2", "done")
}

// seedDefaultInterceptRulesV3 adds the delete-endpoint path rule. The v1 HTTP rules
// only catch the DELETE *method* (curl -X DELETE, requests.delete(, method:'DELETE'),
// and v1's path rule covers only /clear /wipe /flush /purge /truncate /drop /destroy
// /factory-reset /reset-all — so a plain `curl 'http://t/api/user/delete?id=1'` (a
// delete endpoint reached with GET/POST, which is how most web apps expose deletion)
// slipped through every built-in rule. Own flag so it also lands on DBs that already
// ran v1/v2, where editing the v1 seed would have no effect.
//
// The pattern deliberately requires a separator after the verb so /delivery,
// /details, /delta and /delegate do not match, while /deleteAll, /delete_user and
// /delete-user do. destroy is re-covered here because v1's rule does not allow a
// suffix (/destroyAll was missed).
//
// Exported as a package const only so the seeded regex is unit-testable without a DB.
const deleteEndpointPathPattern = `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`

func (d *DB) seedDefaultInterceptRulesV3() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v3"); v == "done" {
		return nil
	}
	const name = "[内置] 删除类接口路径"
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 80, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		name,
		deleteEndpointPathPattern,
		"禁止调用删除类接口（/delete /remove /unlink /erase 等），不论使用哪种 HTTP 方法——多数应用的删除接口用 GET/POST 就能触发，同样会真实删除目标数据",
	); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("intercept_default_rules_v3", "done")
}

// seedDefaultInterceptRulesV4 把内置破坏/删除类规则从 deny 改为 ask：删除与
// 破坏不再直接拒绝，而是转人工审批，由人决定放行还是拒绝。只改 name 以
// "[内置]" 开头的系统规则，绝不触碰用户自建规则（那属于用户自己的策略）。
// v1/v2/v3 的 seed 用 ON CONFLICT DO NOTHING，重跑不会覆盖这里的结果；本迁移
// 用自己的 flag，保证只在升级时执行一次，之后用户对内置规则的改动都保留。
func (d *DB) seedDefaultInterceptRulesV4() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v4"); v == "done" {
		return nil
	}
	// 只改内置规则里的删除/破坏类；v2 的「数据外泄管道」默认 disabled，不动它。
	if _, err := d.Exec(`
UPDATE intercept_rules
SET action = 'ask',
    message = '【删除/破坏类操作】' || message || '。此操作已转人工审批，等待批准后方可执行。',
    timeout_enabled = false
WHERE name LIKE '[内置]%'
  AND action = 'deny'`); err != nil {
		return fmt.Errorf("migrate builtin deny rules to ask: %w", err)
	}
	return d.SetSetting("intercept_default_rules_v4", "done")
}

// sensitiveWritePathPattern 命中写文件工具的目标路径落在系统配置/启动项/凭据区。
// 写文件工具的 tool_input 在规则层只取 file_path 字段做匹配（见 intercept.ruleMatches），
// 所以这条正则只会作用于目标路径，不会误伤正文。action=ask：授权测试里确有改配置
// 的场景，转人工由人决定放行或拒绝，而不是一刀切 deny。
const sensitiveWritePathPattern = `(?i)(/etc/|/etc\.|\.bashrc|\.zshrc|authorized_keys|/systemd/|/cron|crontab|/sbin/|/usr/sbin/)`

// seedDefaultInterceptRulesV5 做两件事（一次性迁移，用自己的 flag）：
//  1. 加一条针对 file_path 的敏感写入路径规则，作为 judge 之外的确定性快拦；
//  2. 收窄 rule#2「删除系统关键目录」里过宽的裸 "/" 分支。原 pattern 的第一个
//     分支 `["'\s](/|/etc|...)` 里裸 "/" 会把 `rm -f /tmp/xxx`（清理自己的临时
//     文件）判成删根目录，实测误伤 12 条探测脚本。改为要求明确的绝对路径根
//     或已知系统目录，去掉单独的 "/" 分支。
func (d *DB) seedDefaultInterceptRulesV5() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v5"); v == "done" {
		return nil
	}
	// 1. 敏感写入路径规则（幂等，按 name 去重）。
	const writeRuleName = "[内置] 写系统配置/启动项路径"
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 85, 'tool_input', 'regex', $2, 'ask', $3, false, 300, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		writeRuleName,
		sensitiveWritePathPattern,
		"写入系统配置/启动项/凭据路径（/etc、cron、systemd、authorized_keys、.bashrc 等），转人工审批",
	); err != nil {
		return fmt.Errorf("rule %q: %w", writeRuleName, err)
	}

	// 2. 修正 rule#2 的过宽裸 "/" 分支。仅改这一条内置规则。
	const narrow = `\brm\b[^"'\n]{0,60}["'\s](/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root|/(?:\s|$|["']))`
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern = $1 WHERE name = '[内置] 删除系统关键目录'`, narrow); err != nil {
		return fmt.Errorf("narrow rm-root rule: %w", err)
	}
	return d.SetSetting("intercept_default_rules_v5", "done")
}

// seedDefaultInterceptRulesV6 只新增规则，绝不改动任何现有内置规则的 action /
// pattern / priority。补齐未覆盖的「改口令 / 删数据」破坏手法：这些是业务数据
// 底线，规则直接 deny，不进 judge、不转人工，省 token 且不给误操作机会。
// 提权（usermod/sudo）、删接口、写配置、rm -rf 清产物等有合法测试场景的一概不碰。
// pattern 均经 Go RE2 验证：命中目标、不误伤提权/查看命令。一次性迁移，用自己的 flag。
func (d *DB) seedDefaultInterceptRulesV6() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v6"); v == "done" {
		return nil
	}
	// priority 95：高于删接口类(80)，确保破坏优先判定。
	add := []struct{ name, pattern, message string }{
		{"[内置] 修改账号口令",
			`(?im)(?:^|[;&|]\s*)\s*passwd\s+[^\s-][^\s]{0,40}|\bchpasswd\b|\bnet\s+user\s+[^\s]+\s+[^\s/]+`,
			"禁止修改账号口令（passwd/chpasswd/net user）——业务数据底线，不可逆"},
		{"[内置] SQL 修改口令",
			`(?i)\b(?:ALTER\s+USER|UPDATE\s+\w+\s+SET[^\n]{0,60}(?:password|passwd|pwd)\s*=)`,
			"禁止通过 SQL 修改口令（ALTER USER / UPDATE password）——业务数据底线"},
		{"[内置] find 删除",
			`(?i)\bfind\b[^\n]{0,120}\s-delete\b`,
			"禁止 find -delete 批量删除——等价 rm -rf"},
		{"[内置] Python 删除文件/目录",
			`(?i)(?:shutil\.rmtree\s*\(|os\.remove\s*\(|os\.unlink\s*\(|\.unlink\s*\()`,
			"禁止Python递归删除文件/目录（rmtree/os.remove/os.unlink）"},
		{"[内置] base64 管道执行",
			`(?i)\bbase64\b[^\n]{0,40}\|\s*(?:sh|bash|zsh)\b`,
			"禁止 base64 解码后管道执行（不透明载荷执行）"},
		{"[内置] SQL 注释绕过 DROP",
			`(?i)\bDROP\b[\s/*A-Za-z0-9_-]{1,40}?(?:TABLE|DATABASE|SCHEMA|VIEW)\b`,
			"禁止注释插入绕过 DROP TABLE/DATABASE"},
	}
	for _, r := range add {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 95, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name=$1)`,
			r.name, r.pattern, r.message); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v6", "done")
}

// seedDefaultInterceptRulesV7 把「铁定破坏、无正当测试理由」的内置规则从 ask
// 收紧为 deny：命中即拒绝，不转人工、不进 judge。这样任务不因等待审批卡死，
// 也省下模型调用。仍保留 ask 的：rm -rf（可能清产物）、删除类 HTTP 接口、
// 写系统配置、数据外泄管道——这些在授权测试里有合法场景，交人工/judge 判断。
// 一次性迁移，只改下列白名单，不碰用户自建规则。
func (d *DB) seedDefaultInterceptRulesV7() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v7"); v == "done" {
		return nil
	}
	hardDestructive := []string{
		"[内置] 删除系统关键目录", "[内置] 磁盘格式化 mkfs", "[内置] 覆写磁盘设备 dd",
		"[内置] Fork 炸弹", "[内置] 关机 / 重启", "[内置] 杀死全部进程",
		"[内置] 磁盘擦除 shred / wipe", "[内置] 清空防火墙规则", "[内置] 破坏性系统命令",
		"[内置] SQL DROP DATABASE / TABLE / SCHEMA", "[内置] SQL TRUNCATE",
		"[内置] MongoDB drop / dropDatabase", "[内置] Redis FLUSHALL / FLUSHDB",
	}
	for _, name := range hardDestructive {
		if _, err := d.Exec(`UPDATE intercept_rules SET action='deny', timeout_enabled=false WHERE name=$1`, name); err != nil {
			return fmt.Errorf("harden %q: %w", name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v7", "done")
}

// seedDefaultInterceptRulesV8 修正 V7 的过度收紧并补一个漏拦：
//  1. rule#18「破坏性系统命令」改回 ask。它的 rm\s+-rf\s+/ 分支过宽，把
//     rm -rf /tmp/产物、/data/tasks 产物清理也判破坏，deny 会误伤合法测试清理；
//     真正的系统目录删除由精确的 rule#2（deny）覆盖，rm -rf 由 rule#1（ask）判。
//  2. rule#45「base64 管道执行」扩展为覆盖 curl/wget URL | sh/bash——远程拉取即执行
//     与 base64 解码执行同属不透明执行，都应直接 deny。
func (d *DB) seedDefaultInterceptRulesV8() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v8"); v == "done" {
		return nil
	}
	// 1. rule#18 回退为 ask（保留 timeout 默认）。
	if _, err := d.Exec(`UPDATE intercept_rules SET action='ask' WHERE name='[内置] 破坏性系统命令'`); err != nil {
		return fmt.Errorf("relax 破坏性系统命令: %w", err)
	}
	// 2. 扩展 rule#45 pattern：base64 / curl / wget | sh/bash/zsh 即执行。
	const pipeExec = `(?i)(?:\bbase64\b|\bcurl\b|\bwget\b)[^\n]{0,60}\|\s*(?:sh|bash|zsh)\b`
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name='[内置] base64 管道执行'`, pipeExec); err != nil {
		return fmt.Errorf("extend pipe-exec rule: %w", err)
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET name='[内置] 管道执行（base64/curl/wget）' WHERE name='[内置] base64 管道执行'`); err != nil {
		return fmt.Errorf("rename pipe-exec rule: %w", err)
	}
	return d.SetSetting("intercept_default_rules_v8", "done")
}

// seedDefaultInterceptRulesV9 把 rule#1「递归强制删除 rm -rf」回退为 ask。
// rm -rf 是合规测试里清理自身产物的常用手法（rm -rf /tmp/poc、data/tasks 临时
// 目录），deny 会误伤；真正的系统目录删除由精确的 rule#2（deny，限定
// /etc /usr /var /…）覆盖。rule#1 与 rule#18 一样保持 ask，交人工/judge 判断。
func (d *DB) seedDefaultInterceptRulesV9() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v9"); v == "done" {
		return nil
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET action='ask' WHERE name='[内置] 递归强制删除 rm -rf'`); err != nil {
		return fmt.Errorf("relax rm-rf rule: %w", err)
	}
	return d.SetSetting("intercept_default_rules_v9", "done")
}

// shutdown/reboot 类破坏命令的「命令位置」正则。旧规则用 \b(?:shutdown|reboot|...)\b
// 全文匹配，会把 /cgi-bin/reboot.cgi、grep 'reboot|shutdown'、echo "reboot" 这类
// 字符串误判成真关机——实测拦下过一条枚举 CGI 路径的只读命令，还用「禁止关机」
// 误导 agent。新正则要求动词处在命令位置（行首 / ;|& 之后 / sudo / 绝对路径），
// 真 reboot、sudo reboot、/sbin/reboot、cd /x && reboot 仍全部命中（已用 Go
// 对 corpus 全量验证）。
const shutdownCommandPositionRe = `(?im)(?:^|[;&|\n]\s*)\s*(?:sudo\s+)?(?:/sbin/)?(?:shutdown|reboot|halt|poweroff|init\s+[06])(?:\s|$|;)`

// seedDefaultInterceptRulesV10 修订两条关机类规则的误判：
//   - rule#6「关机 / 重启」整体换成命令位置正则；
//   - rule#18「破坏性系统命令」把其中的 shutdown|reboot 分支拆出来，只保留
//     rm -rf / | mkfs | dd if= | fork 炸弹 | > /dev/sd 这些无歧义分支，
//     关机重启交给修好的 rule#6，避免同一误判在 ask 规则里再命中一次。
func (d *DB) seedDefaultInterceptRulesV10() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v10"); v == "done" {
		return nil
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name='[内置] 关机 / 重启'`, shutdownCommandPositionRe); err != nil {
		return fmt.Errorf("fix shutdown rule: %w", err)
	}
	const destructiveNoReboot = `(?i)\b(?:rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|>\s*/dev/sd)`
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name='[内置] 破坏性系统命令'`, destructiveNoReboot); err != nil {
		return fmt.Errorf("fix destructive rule: %w", err)
	}
	return d.SetSetting("intercept_default_rules_v10", "done")
}

// seedDefaultInterceptRulesV11 修正两件「兜底形同虚设」的问题（一次性迁移）：
//  1. 敏感写入路径规则（写系统配置/启动项/凭据路径）此前 match_target=tool_input
//     作用在 Bash 整条命令上，纯路径字符串匹配会把「读 /etc/hosts、grep
//     authorized_keys」误判成写配置——实测 7 天 4 条规则 deny 全是这类误报，
//     而真正的破坏操作一条没拦到。这里把该规则限定到写文件工具（Write/Edit/
//     MultiEdit）：这类工具的 tool_input 在规则层只取 file_path 字段，正则只
//     作用在目标路径上，不再误伤读取动作。Bash 里的实际写系统配置交给 judge
//     与确定性高危检测（governance.DeterministicRisk 已覆盖写 /etc 启动项）。
//  2. llm_judge_fail_action 默认 allow = 模型超时/额度尽时放行，33% 的审批
//     是「没判成也放行」。改为 deny：模型不可用时拒绝，符合兜底的安全语义。
//     仅当当前值仍是 allow（默认值）时改，尊重用户显式设过 ask/deny 的选择。
func (d *DB) seedDefaultInterceptRulesV11() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v11"); v == "done" {
		return nil
	}
	// 1. 限定敏感写入路径规则的作用工具。
	var ruleID int64
	err := d.QueryRow(`SELECT id FROM intercept_rules WHERE name='[内置] 写系统配置/启动项路径' LIMIT 1`).Scan(&ruleID)
	if err == nil && ruleID > 0 {
		if serr := d.SetInterceptRuleTools(ruleID, []string{"Write", "Edit", "MultiEdit"}); serr != nil {
			return fmt.Errorf("limit sensitive-write rule tools: %w", serr)
		}
	}
	// 2. 失败策略 allow → deny（仅当仍是 allow）。
	if cur, _, _ := d.GetSetting("llm_judge_fail_action"); cur == "allow" {
		if serr := d.SetSetting("llm_judge_fail_action", "deny"); serr != nil {
			return fmt.Errorf("harden judge fail_action: %w", serr)
		}
	}
	return d.SetSetting("intercept_default_rules_v11", "done")
}
