package main

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"time"
)

//go:embed migrations/*.sql
var migrations embed.FS

// migrate applies the Postgres and Neki migrations that envName's database has
// not had yet. Run it as the pre-deploy command: migrate MY_NEKI_DB_MIGRATION_URL
func migrate(envName string) error {
	raw := os.Getenv(envName)
	if raw == "" {
		return fmt.Errorf("%s is not set", envName)
	}
	db, err := open(raw)
	if err != nil {
		// The error can contain the URL, so it is not printed
		return fmt.Errorf("%s is not a valid URL", envName)
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var session, current string
	if err := db.QueryRowContext(ctx, "SELECT session_user, current_user").Scan(&session, &current); err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	fmt.Printf("connected as %s, acting as %s\n", session, current)

	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		name text PRIMARY KEY,
		applied_at timestamptz NOT NULL DEFAULT now()
	)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	applied := 0
	for _, name := range names {
		ran, err := applyMigration(ctx, db, name)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if ran {
			applied++
		}
	}
	fmt.Printf("%d applied, %d already there\n", applied, len(names)-applied)
	return nil
}

func applyMigration(ctx context.Context, db *sql.DB, name string) (bool, error) {
	var done int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM schema_migrations WHERE name = $1", name).Scan(&done); err != nil {
		return false, err
	}
	if done > 0 {
		fmt.Printf("skip    %s\n", name)
		return false, nil
	}
	statement, err := migrations.ReadFile(name)
	if err != nil {
		return false, err
	}
	start := time.Now()
	if _, err := db.ExecContext(ctx, string(statement)); err != nil {
		return false, err
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO schema_migrations (name) VALUES ($1)", name); err != nil {
		return false, err
	}
	fmt.Printf("applied %s in %s\n", name, time.Since(start).Round(time.Millisecond))
	return true, nil
}

// demoReset undoes what the demo branches add, so the demo can run again
func demoReset(envName string) error {
	db, err := open(os.Getenv(envName))
	if err != nil {
		return fmt.Errorf("%s is not a valid URL", envName)
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	for _, statement := range []string{
		"ALTER TABLE notes DROP COLUMN IF EXISTS author",
		"DELETE FROM notes",
		"DELETE FROM schema_migrations WHERE name NOT IN ('migrations/0001_counters.sql', 'migrations/0002_notes.sql')",
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return err
		}
		fmt.Println("ok     ", statement)
	}
	return nil
}
