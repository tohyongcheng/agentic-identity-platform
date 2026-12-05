package store

import (
	"database/sql"

	// pgx stdlib driver (BSD-licensed, free). Registered here so the
	// store package can open a real Postgres with database/sql.
	_ "github.com/jackc/pgx/v5/stdlib"
)

func openSQLDB(dsn string) (*sql.DB, error) {
	return sql.Open("pgx", dsn)
}
