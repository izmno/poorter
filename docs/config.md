# Configuration

Poorter reads one YAML config file. Secrets are never written in that file. Each secret is the name of an environment variable.

## Store

```yaml
store:
  driver: mysql
  dsn_env: POORTER_STORE_DSN
```

`store.driver` is `mysql` or `sqlite`. `store.dsn_env` names the environment variable that holds the DSN. The DSN can contain a password, so Poorter never prints it.

### MySQL TLS

The MySQL DSN must use the form `user[:pass]@tcp(host:port)/dbname[?params]` or `user[:pass]@unix(/path/to/mysql.sock)/dbname[?params]`. A legacy DSN without `/dbname` is refused.

MySQL connections to a remote host use TLS with certificate verification by default. A DSN that disables TLS, or that skips verification (`tls=false`, `tls=true`, `tls=skip-verify`, and the matching `ssl` values), is refused.

Plaintext is allowed only when the host is loopback (`localhost`, `127.0.0.1`, `::1`) or the DSN uses a unix socket. Local development and CI can keep using a loopback DSN such as `poorter@tcp(127.0.0.1:3306)/poorter`.

Example remote DSN, stored only in the environment:

```text
poorter@tcp(db.example.com:3306)/poorter
```

### SQLite files

A SQLite database file is created with mode `0600`. Journal and WAL files are kept at the same mode.

## Migrations

`poorter migrate` applies pending migrations and records each one in `poorter_schema_migrations` only after that migration fully succeeds.

Every table a migration names must start with `poorter_`. Comments are stripped first. A statement whose kind cannot be classified is refused.

MySQL auto-commits DDL. Each MySQL migration must therefore be one idempotent statement, such as `CREATE TABLE IF NOT EXISTS poorter_...` or `DROP TABLE IF EXISTS poorter_...`. A later `poorter migrate` can retry that statement safely if the previous run failed before the migration was recorded.
