//! Conditional extended `neotales-dbapi` schema (`vs_*` tables) and 4-dialect helpers
//! (`SQLite`, `PostgreSQL`, `MySQL`, `MSSQL`) for persistent OIDC clients, org-wide & per-app
//! RBAC, self-service org policies/domains/IdPs, SCIM tokens, and Authentik-style protected sites
//! (`vs_proxy_app`).

use std::borrow::Cow;
use std::fmt::Write as _;

use neotales_dbapi::{
    DbError, DbType, Dialect, ErrorKind, Parameter, Pool, QueryOptions, Row, TxOptions, Value,
};
use vaelx_auth_core::Id;

use crate::config::VaelspireBootstrapConfig;

/// Returns all DDL statements required for enabled `vs_*` modules in the given `dialect`.
#[must_use]
pub fn extended_schema_statements(
    dialect: Option<Dialect>,
    cfg: &VaelspireBootstrapConfig,
) -> Vec<String> {
    let dialect = dialect.unwrap_or(Dialect::Sqlite);
    crate::migrations::extended_schema_plan(dialect, cfg)
        .to_sql(dialect)
        .unwrap_or_default()
}

/// Conditionally creates enabled `vs_*` tables over `pool` (`neotales-dbapi`, zero `SQLx`).
///
/// Only enabled feature modules materialize their extended tables so minimal deployments keep
/// an uncluttered schema cleanly aligned with `vaelx-auth-migrations`.
///
/// # Errors
/// Returns [`DbError`] if any DDL execution fails.
pub async fn ensure_extended_schema(
    pool: &dyn Pool,
    cfg: &VaelspireBootstrapConfig,
) -> Result<(), DbError> {
    for stmt in extended_schema_statements(pool.dialect(), cfg) {
        pool.execute_async(&stmt, QueryOptions::new()).await?;
    }
    Ok(())
}

/// Converts an [`Id`] into a byte-encoded [`Value`] matching `vs_*` (`BLOB` / `BYTEA` /
/// `BINARY(16)` / `VARBINARY(16)`) columns.
#[must_use]
pub fn id_value(id: Id) -> Value {
    Value::Bytes(id.as_bytes().to_vec())
}

/// Encodes an [`Id`] as a bound [`Parameter`].
///
/// # Errors
/// Returns [`DbError`] if parameter construction fails.
pub fn id_param(id: Id) -> Result<Parameter, DbError> {
    Parameter::new(DbType::Bytes, Value::Bytes(id.as_bytes().to_vec()))
}

/// Encodes an optional [`Id`] as a nullable `Bytes` [`Parameter`].
///
/// # Errors
/// Returns [`DbError`] if parameter construction fails.
pub fn opt_id_param(id: Option<Id>) -> Result<Parameter, DbError> {
    opt_bytes_param(id.as_ref().map(|v| v.as_bytes().as_slice()))
}

/// Encodes raw bytes as a bound `Bytes` [`Parameter`].
///
/// # Errors
/// Returns [`DbError`] if parameter construction fails.
pub fn bytes_param(bytes: &[u8]) -> Result<Parameter, DbError> {
    Parameter::new(DbType::Bytes, Value::Bytes(bytes.to_vec()))
}

/// Encodes a string slice as a bound `Text` [`Parameter`].
///
/// # Errors
/// Returns [`DbError`] if parameter construction fails.
pub fn text_param(s: &str) -> Result<Parameter, DbError> {
    Parameter::new(DbType::Text, Value::Text(s.to_owned()))
}

/// Encodes an optional string slice as a nullable `Text` [`Parameter`].
///
/// # Errors
/// Returns [`DbError`] if parameter construction fails.
pub fn opt_text_param(s: Option<&str>) -> Result<Parameter, DbError> {
    match s {
        Some(v) => Parameter::new(DbType::Text, Value::Text(v.to_owned())),
        None => Parameter::new(DbType::Text, Value::Null(DbType::Text)),
    }
}

/// Encodes an `i64` integer as a bound `I64` [`Parameter`].
///
/// # Errors
/// Returns [`DbError`] if parameter construction fails.
pub fn i64_param(v: i64) -> Result<Parameter, DbError> {
    Parameter::new(DbType::I64, Value::I64(v))
}

/// Encodes an optional byte slice as a nullable `Bytes` [`Parameter`].
///
/// # Errors
/// Returns [`DbError`] if parameter construction fails.
pub fn opt_bytes_param(bytes: Option<&[u8]>) -> Result<Parameter, DbError> {
    match bytes {
        Some(v) => Parameter::new(DbType::Bytes, Value::Bytes(v.to_vec())),
        None => Parameter::new(DbType::Bytes, Value::Null(DbType::Bytes)),
    }
}

/// Decodes an [`Id`] from a `Row` cell (`Bytes`, `Uuid`, or UUID string).
///
/// # Errors
/// Returns [`DbError`] if the column is missing, null, or malformed.
pub fn decode_id_cell(row: &Row, col: &str) -> Result<Id, DbError> {
    for (name, val) in row.columns() {
        if name == col {
            return match val {
                Value::Bytes(b) => Id::from_slice(b).map_err(|_| DbError::new(ErrorKind::Decode)),
                Value::Uuid(b) => Ok(Id::from_bytes(*b)),
                Value::Text(s) => Id::parse_str(s).map_err(|_| DbError::new(ErrorKind::Decode)),
                Value::Null(_) => Err(DbError::new(ErrorKind::Null)),
                _ => Err(DbError::new(ErrorKind::WrongType)),
            };
        }
    }
    Err(DbError::new(ErrorKind::Missing))
}

fn replace_placeholders(sqlite_sql: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(sqlite_sql.len() + 16);
    let mut idx = 1_usize;
    for ch in sqlite_sql.chars() {
        if ch == '?' {
            let _ = write!(out, "{prefix}{idx}");
            idx += 1;
        } else {
            out.push(ch);
        }
    }
    out
}

fn rewrite_mssql_select_limit(sql: &str) -> String {
    let trimmed = sql.trim_end_matches(|c: char| c.is_ascii_whitespace() || c == ';');
    let Some(limit_pos) = trimmed.rfind(" LIMIT ") else {
        return sql.to_owned();
    };
    let limit_arg = trimmed[limit_pos + " LIMIT ".len()..].trim();
    let valid_token = !limit_arg.is_empty()
        && (limit_arg.chars().all(|c| c.is_ascii_digit())
            || limit_arg
                .strip_prefix("@P")
                .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())));
    if !valid_token {
        return sql.to_owned();
    }
    let body = trimmed[..limit_pos].trim_end();
    if let Some(after_distinct) = body.strip_prefix("SELECT DISTINCT ") {
        format!("SELECT DISTINCT TOP ({limit_arg}) {after_distinct}")
    } else if let Some(after_select) = body.strip_prefix("SELECT ") {
        format!("SELECT TOP ({limit_arg}) {after_select}")
    } else {
        sql.to_owned()
    }
}

/// Pure SQL translator from canonical SQLite-style `?` / trailing `LIMIT` SQL into dialect-native
/// SQL (`PostgreSQL` `$1..$n`, `MySQL` `?`, `MSSQL` `@P1..@Pn` + `SELECT TOP (...)`).
#[must_use]
pub fn translate_sql(dialect: Option<Dialect>, sqlite_sql: &str) -> Cow<'_, str> {
    match dialect {
        Some(Dialect::Postgres) if sqlite_sql.contains('?') => {
            Cow::Owned(replace_placeholders(sqlite_sql, "$"))
        }
        Some(Dialect::Mssql) => {
            let replaced = if sqlite_sql.contains('?') {
                replace_placeholders(sqlite_sql, "@P")
            } else {
                sqlite_sql.to_owned()
            };
            Cow::Owned(rewrite_mssql_select_limit(&replaced))
        }
        _ => Cow::Borrowed(sqlite_sql),
    }
}

/// Converts canonical `?` / trailing `LIMIT` SQL to the target pool's dialect.
#[must_use]
pub fn dialect_sql<'a>(pool: &dyn Pool, sqlite_sql: &'a str) -> Cow<'a, str> {
    translate_sql(pool.dialect(), sqlite_sql)
}

/// Renders an idempotent insert statement (`ON CONFLICT DO NOTHING` / `INSERT IGNORE` / `NOT EXISTS`).
#[must_use]
pub fn render_insert_ignore(
    dialect: Option<Dialect>,
    table: &str,
    columns: &[&str],
    key_columns: &[&str],
) -> String {
    let cols = columns.join(", ");
    match dialect {
        Some(Dialect::Postgres) => {
            let vals = (1..=columns.len())
                .map(|i| format!("${i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let keys = key_columns.join(", ");
            format!("INSERT INTO {table} ({cols}) VALUES ({vals}) ON CONFLICT ({keys}) DO NOTHING")
        }
        Some(Dialect::MySql) => {
            let vals = vec!["?"; columns.len()].join(", ");
            format!("INSERT IGNORE INTO {table} ({cols}) VALUES ({vals})")
        }
        Some(Dialect::Mssql) => {
            let vals = (1..=columns.len())
                .map(|i| format!("@P{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let predicates = key_columns
                .iter()
                .filter_map(|key| {
                    columns
                        .iter()
                        .position(|c| c == key)
                        .map(|idx| format!("{key} = @P{}", idx + 1))
                })
                .collect::<Vec<_>>()
                .join(" AND ");
            format!(
                "INSERT INTO {table} ({cols}) SELECT {vals} WHERE NOT EXISTS (SELECT 1 FROM {table} WHERE {predicates})"
            )
        }
        _ => {
            let vals = vec!["?"; columns.len()].join(", ");
            let keys = key_columns.join(", ");
            format!("INSERT INTO {table} ({cols}) VALUES ({vals}) ON CONFLICT ({keys}) DO NOTHING")
        }
    }
}

/// Executes an idempotent insert (`ON CONFLICT DO NOTHING` / `INSERT IGNORE` / `NOT EXISTS`).
///
/// # Errors
/// Returns [`DbError`] on database execution failure.
pub async fn exec_insert_ignore(
    pool: &dyn Pool,
    table: &str,
    columns: &[&str],
    key_columns: &[&str],
    params: &[Parameter],
) -> Result<u64, DbError> {
    if pool.dialect() == Some(Dialect::Mssql) {
        let cols = columns.join(", ");
        let vals = (1..=columns.len())
            .map(|i| format!("@P{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("INSERT INTO {table} ({cols}) VALUES ({vals})");
        return match pool
            .execute_async(&sql, QueryOptions::new().bind_all(params))
            .await
        {
            Ok(affected) => Ok(affected),
            Err(err) if err.kind() == neotales_dbapi::ErrorKind::Constraint => Ok(0),
            Err(err) => Err(err),
        };
    }
    let sql = render_insert_ignore(pool.dialect(), table, columns, key_columns);
    pool.execute_async(&sql, QueryOptions::new().bind_all(params))
        .await
}

/// Renders a single-statement upsert SQL for `SQLite`, `PostgreSQL`, or `MySQL`.
#[must_use]
pub fn render_upsert(
    dialect: Option<Dialect>,
    table: &str,
    columns: &[&str],
    key_columns: &[&str],
    update_columns: &[&str],
) -> String {
    let cols = columns.join(", ");
    match dialect {
        Some(Dialect::Postgres) => {
            let vals = (1..=columns.len())
                .map(|i| format!("${i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let keys = key_columns.join(", ");
            let sets = update_columns
                .iter()
                .map(|c| format!("{c} = excluded.{c}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "INSERT INTO {table} ({cols}) VALUES ({vals}) ON CONFLICT ({keys}) DO UPDATE SET {sets}"
            )
        }
        Some(Dialect::MySql) => {
            let vals = vec!["?"; columns.len()].join(", ");
            let sets = update_columns
                .iter()
                .map(|c| format!("{c} = VALUES({c})"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("INSERT INTO {table} ({cols}) VALUES ({vals}) ON DUPLICATE KEY UPDATE {sets}")
        }
        _ => {
            let vals = vec!["?"; columns.len()].join(", ");
            let keys = key_columns.join(", ");
            let sets = update_columns
                .iter()
                .map(|c| format!("{c} = excluded.{c}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "INSERT INTO {table} ({cols}) VALUES ({vals}) ON CONFLICT ({keys}) DO UPDATE SET {sets}"
            )
        }
    }
}

/// Renders `(update_sql, insert_sql)` for `MSSQL` transactional upsert alongside matching
/// update parameter column indices.
#[must_use]
pub fn render_mssql_upsert(
    table: &str,
    columns: &[&str],
    key_columns: &[&str],
    update_columns: &[&str],
) -> (String, Vec<usize>, String) {
    let mut update_indices = Vec::with_capacity(update_columns.len() + key_columns.len());
    let mut sets = Vec::with_capacity(update_columns.len());
    for (pos, col) in update_columns.iter().enumerate() {
        let src_idx = columns.iter().position(|c| c == col).unwrap_or(0);
        update_indices.push(src_idx);
        sets.push(format!("{col} = @P{}", pos + 1));
    }
    let mut predicates = Vec::with_capacity(key_columns.len());
    for key in key_columns {
        let pos = update_indices.len() + 1;
        let src_idx = columns.iter().position(|c| c == key).unwrap_or(0);
        update_indices.push(src_idx);
        predicates.push(format!("{key} = @P{pos}"));
    }
    let update_sql = format!(
        "UPDATE {table} SET {} WHERE {}",
        sets.join(", "),
        predicates.join(" AND ")
    );
    let cols = columns.join(", ");
    let vals = (1..=columns.len())
        .map(|i| format!("@P{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let insert_sql = format!("INSERT INTO {table} ({cols}) VALUES ({vals})");
    (update_sql, update_indices, insert_sql)
}

/// Executes an upsert (`ON CONFLICT DO UPDATE` / `ON DUPLICATE KEY UPDATE` / transactional `MSSQL`
/// `UPDATE` then `INSERT`).
///
/// # Errors
/// Returns [`DbError`] on database execution failure.
pub async fn exec_upsert(
    pool: &dyn Pool,
    table: &str,
    columns: &[&str],
    key_columns: &[&str],
    update_columns: &[&str],
    params: &[Parameter],
) -> Result<u64, DbError> {
    if pool.dialect() == Some(Dialect::Mssql) {
        let (update_sql, update_indices, insert_sql) =
            render_mssql_upsert(table, columns, key_columns, update_columns);
        let update_params = update_indices
            .into_iter()
            .map(|idx| params[idx].clone())
            .collect::<Vec<_>>();
        let mut conn = pool.acquire_async().await?;
        let mut tx = conn.begin_async(TxOptions::default()).await?;
        let updated = tx
            .execute_async(&update_sql, QueryOptions::new().bind_all(&update_params))
            .await?;
        let affected = if updated > 0 {
            updated
        } else {
            tx.execute_async(&insert_sql, QueryOptions::new().bind_all(params))
                .await?
        };
        tx.commit_async().await?;
        return Ok(affected);
    }
    let sql = render_upsert(pool.dialect(), table, columns, key_columns, update_columns);
    pool.execute_async(&sql, QueryOptions::new().bind_all(params))
        .await
}

/// Executes a parameterized SQL statement on `pool` using dialect-translated SQL.
///
/// # Errors
/// Returns [`DbError`] on database execution failure.
pub async fn exec(pool: &dyn Pool, sqlite_sql: &str, params: &[Parameter]) -> Result<u64, DbError> {
    let sql = dialect_sql(pool, sqlite_sql);
    pool.execute_async(sql.as_ref(), QueryOptions::new().bind_all(params))
        .await
}

/// Fetches a single row from `pool` using dialect-translated SQL.
///
/// # Errors
/// Returns [`DbError`] when no row matches or execution fails.
pub async fn fetch_one(
    pool: &dyn Pool,
    sqlite_sql: &str,
    params: &[Parameter],
) -> Result<Row, DbError> {
    let sql = dialect_sql(pool, sqlite_sql);
    pool.fetch_one_async(sql.as_ref(), QueryOptions::new().bind_all(params))
        .await
}

/// Fetches all matching rows from `pool` using dialect-translated SQL.
///
/// # Errors
/// Returns [`DbError`] on query execution failure.
pub async fn fetch_all(
    pool: &dyn Pool,
    sqlite_sql: &str,
    params: &[Parameter],
) -> Result<Vec<Row>, DbError> {
    let sql = dialect_sql(pool, sqlite_sql);
    pool.fetch_all_async(sql.as_ref(), QueryOptions::new().bind_all(params))
        .await
}

#[cfg(test)]
mod tests {
    use neotales_dbapi::Dialect;

    use super::{
        extended_schema_statements, render_insert_ignore, render_mssql_upsert, render_upsert,
        translate_sql,
    };
    use crate::config::VaelspireBootstrapConfig;

    #[test]
    fn translate_sql_handles_all_four_dialects_and_limits() {
        let q = "SELECT id, action FROM auth_audit WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?";
        assert_eq!(translate_sql(Some(Dialect::Sqlite), q), q);
        assert_eq!(translate_sql(Some(Dialect::MySql), q), q);
        assert_eq!(
            translate_sql(Some(Dialect::Postgres), q),
            "SELECT id, action FROM auth_audit WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2"
        );
        assert_eq!(
            translate_sql(Some(Dialect::Mssql), q),
            "SELECT TOP (@P2) id, action FROM auth_audit WHERE tenant_id = @P1 ORDER BY created_at DESC"
        );

        let lit = "SELECT name FROM vs_group WHERE tenant_id = ? AND id = ? LIMIT 1";
        assert_eq!(
            translate_sql(Some(Dialect::Mssql), lit),
            "SELECT TOP (1) name FROM vs_group WHERE tenant_id = @P1 AND id = @P2"
        );
    }

    #[test]
    fn insert_ignore_and_upsert_render_cleanly_for_all_dialects() {
        let cols = &["role_id", "permission_id"];
        let keys = &["role_id", "permission_id"];
        assert!(
            render_insert_ignore(Some(Dialect::MySql), "vs_app_role_permission", cols, keys)
                .starts_with("INSERT IGNORE INTO vs_app_role_permission")
        );
        assert!(
            render_insert_ignore(Some(Dialect::Mssql), "vs_app_role_permission", cols, keys)
                .contains("WHERE NOT EXISTS (SELECT 1 FROM vs_app_role_permission WHERE role_id = @P1 AND permission_id = @P2)")
        );

        let pg_upsert = render_upsert(
            Some(Dialect::Postgres),
            "vs_org_policy",
            &["tenant_id", "email_policy"],
            &["tenant_id"],
            &["email_policy"],
        );
        assert!(pg_upsert.contains("VALUES ($1, $2) ON CONFLICT (tenant_id) DO UPDATE"));

        let mysql_upsert = render_upsert(
            Some(Dialect::MySql),
            "vs_org_policy",
            &["tenant_id", "email_policy"],
            &["tenant_id"],
            &["email_policy"],
        );
        assert!(
            mysql_upsert.contains("ON DUPLICATE KEY UPDATE email_policy = VALUES(email_policy)")
        );

        let (upd, idxs, ins) = render_mssql_upsert(
            "vs_org_policy",
            &["tenant_id", "email_policy"],
            &["tenant_id"],
            &["email_policy"],
        );
        assert_eq!(
            upd,
            "UPDATE vs_org_policy SET email_policy = @P1 WHERE tenant_id = @P2"
        );
        assert_eq!(idxs, vec![1, 0]);
        assert_eq!(
            ins,
            "INSERT INTO vs_org_policy (tenant_id, email_policy) VALUES (@P1, @P2)"
        );
    }

    #[test]
    fn extended_schema_generates_valid_statements_for_mysql_and_mssql() {
        let cfg = VaelspireBootstrapConfig::for_testing();
        let mysql_ddl = extended_schema_statements(Some(Dialect::MySql), &cfg);
        assert_ne!(mysql_ddl.len(), 0);
        assert!(
            mysql_ddl
                .iter()
                .any(|s| s.starts_with("create table if not exists `vs_")
                    && s.contains("varbinary(16)")
                    && s.contains("bigint"))
        );

        let sql_server_ddl = extended_schema_statements(Some(Dialect::Mssql), &cfg);
        assert_ne!(sql_server_ddl.len(), 0);
        assert!(
            sql_server_ddl
                .iter()
                .any(|s| s.starts_with("if object_id('[dbo].")
                    && s.contains("varbinary(16)")
                    && s.contains("nvarchar")
                    && s.contains("bigint"))
        );
    }

    #[tokio::test]
    async fn ensure_extended_schema_executes_on_sqlite() {
        let mut cfg = VaelspireBootstrapConfig::for_testing();
        cfg.enable_saml = true;
        cfg.enable_bots = true;
        let manager = vaelx_laravel_dbapi::DbapiManager::connect(
            &vaelx_laravel_dbapi::DbapiConfig::sqlite_memory(),
        )
        .await
        .expect("sqlite connection");
        let pool = manager.default_pool().expect("default pool");
        super::ensure_extended_schema(&*pool, &cfg)
            .await
            .expect("ensure extended schema executes");
        super::ensure_extended_schema(&*pool, &cfg)
            .await
            .expect("ensure extended schema is idempotent");
    }
}
