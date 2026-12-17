-- P19-12：DB 最小权限一键授权脚本。
--
-- 用法（以有 CREATEDB/CREATEROLE 的迁移角色执行，例如 docker-compose 的 POSTGRES_USER）：
--   psql "$RAPIER_PG_MIGRATE_DSN" -v run_role=rapier_rw -v run_password='强密码' -f scripts/db-least-privilege.sql
--
-- 执行前请确认 RAPIER_PG_MIGRATE_DSN 指向与应用运行 DSN 相同的库；脚本只做授权，
-- 不改应用数据。执行后：
--   RAPIER_PG_DSN='postgres://rapier_rw:强密码@host:5432/rapier?sslmode=disable'
--   RAPIER_PG_MIGRATE_DSN='postgres://原管理员:密码@host:5432/rapier?sslmode=disable'
--
-- 设计纪律：
--   - 运行角色只拿 DML（SELECT/INSERT/UPDATE/DELETE）+ 序列 USAGE/SELECT；
--   - 不给 CREATEDB / CREATEROLE / SUPERUSER，不给 CREATE 权限；
--   - 授权挂在 public schema 的 ALL TABLES / ALL SEQUENCES / ALL FUNCTIONS 上，
--     新表由迁移角色执行 schema.sql 创建后，需重跑本脚本补授权（幂等）。

\set ON_ERROR_STOP on

-- 角色不存在则建；已存在则只改口令，不尝试改 SUPERUSER 等属性（避免误降权迁移角色）。
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'run_role') THEN
        EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L', :'run_role', :'run_password');
    ELSE
        EXECUTE format('ALTER ROLE %I WITH LOGIN PASSWORD %L', :'run_role', :'run_password');
    END IF;
END
$$;

-- 显式回收可能从 PUBLIC 继承的建表权，避免运行角色绕过迁移角色做 DDL。
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO :run_role;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO :run_role;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :run_role;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO :run_role;

-- 未来由迁移角色新建的表自动继承同样的 DML 授权（PG 10+）。
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :run_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO :run_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT EXECUTE ON FUNCTIONS TO :run_role;

-- 兜底断言：运行角色不得具备 DDL/建库能力。若脚本被误用超级用户执行，这里
-- 只检查角色属性，不会自动改（ALTER ROLE NOSUPERUSER 由运维显式决定）。
DO $$
DECLARE
    r record;
BEGIN
    SELECT rolsuper, rolcreatedb, rolcreaterole INTO r FROM pg_roles WHERE rolname = :'run_role';
    IF r.rolsuper OR r.rolcreatedb OR r.rolcreaterole THEN
        RAISE WARNING '运行角色 % 仍具备 SUPERUSER/CREATEDB/CREATEROLE；建议手动 ALTER ROLE 收回', :'run_role';
    END IF;
END
$$;
