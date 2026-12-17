package backup

// DSN 只用于两件事：给 pg_dump/pg_restore 传连接参数，和在 manifest 里留脱敏
// 的源信息。密码只进子进程环境（PGPASSWORD），绝不进 argv、不进 manifest、不进日志。

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/RainClv/rapier/pkg/config"
)

type pgConn struct {
	Host    string
	Port    string
	User    string
	Pass    string
	DBName  string
	SSLMode string
	Params  map[string]string
}

// parseDSN 接受 libpq URL（postgres://user:pass@host:5432/db?sslmode=disable）。
// config.json 的 database.dsn 与 RAPIER_PG_DSN 都是这个形态；key=value 形态明确
// 拒绝，避免自己重写 libpq 解析器引入偏差。
func parseDSN(raw string) (pgConn, error) {
	var out pgConn
	s := strings.TrimSpace(raw)
	if s == "" {
		return out, fmt.Errorf("DSN 为空")
	}
	u, err := url.Parse(s)
	if err != nil {
		return out, fmt.Errorf("DSN 不是合法 URL：%w", err)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return out, fmt.Errorf("DSN  scheme 必须是 postgres/postgresql，得到 %q", u.Scheme)
	}
	out.Host = u.Hostname()
	if out.Host == "" {
		out.Host = "127.0.0.1"
	}
	if p := u.Port(); p != "" {
		out.Port = p
	} else {
		out.Port = "5432"
	}
	if u.User != nil {
		out.User = u.User.Username()
		out.Pass, _ = u.User.Password()
	}
	out.DBName = strings.TrimPrefix(u.Path, "/")
	if out.DBName == "" {
		return out, fmt.Errorf("DSN 缺少库名")
	}
	out.Params = map[string]string{}
	for k, vals := range u.Query() {
		if len(vals) == 0 {
			continue
		}
		out.Params[k] = vals[0]
		if k == "sslmode" {
			out.SSLMode = vals[0]
		}
	}
	if out.SSLMode == "" {
		out.SSLMode = "disable"
	}
	return out, nil
}

// env 返回子进程环境增量。密码单独走 PGPASSWORD；libpq 参数白名单映射，
// 未知参数不猜测——宁可让 pg_dump 用默认，也不把拼写错误的参数注入子进程。
func (c pgConn) env() []string {
	out := []string{
		"PGHOST=" + c.Host,
		"PGPORT=" + c.Port,
		"PGUSER=" + c.User,
		"PGDATABASE=" + c.DBName,
		"PGSSLMODE=" + c.SSLMode,
	}
	if c.Pass != "" {
		out = append(out, "PGPASSWORD="+c.Pass)
	}
	for k, v := range c.Params {
		switch k {
		case "connect_timeout":
			if _, err := strconv.Atoi(v); err == nil {
				out = append(out, "PGCONNECT_TIMEOUT="+v)
			}
		case "application_name":
			out = append(out, "PGAPPNAME="+v)
		}
	}
	return out
}

// safeSource 只留非敏感字段供 manifest 展示。config.Redact 是项目统一的打码器，
// 这里连完整 DSN 都不写，从源头避免泄露。
func (c pgConn) safeSource(dsnSource string) Source {
	return Source{
		DSNSource: dsnSource,
		DBName:    c.DBName,
		DBHost:    c.Host,
		DBUser:    c.User,
	}
}

// resolveDSN 统一解析入口：显式 --dsn 优先，否则走项目既定优先级
// (RAPIER_PG_DSN > config.json)。tool 只关心 URL 形态。
func resolveDSN(explicit string) (pgConn, Source, error) {
	raw := strings.TrimSpace(explicit)
	source := "显式 --dsn"
	if raw == "" {
		var err error
		raw, source, err = config.PostgresDSN()
		if err != nil {
			return pgConn{}, Source{}, err
		}
	}
	c, err := parseDSN(raw)
	if err != nil {
		return pgConn{}, Source{}, fmt.Errorf("%s：%w", source, err)
	}
	return c, c.safeSource(source), nil
}

// redactedDSN 只用于错误提示：把 userinfo 去掉，保留 host/db 便于定位。
func redactedDSN(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "<无法解析的 DSN>"
	}
	u.User = nil
	return u.String()
}
