// Package db opens the Postgres pool and runs transactions.
package db

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"securebank/internal/store"
)

// Open connects with the runtime settings: at most 5 connections
// (Neon pooled endpoint, serverless instances) and a 5-second statement timeout.
func Open(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		// pgx's message can include parts of the URL, so don't wrap it.
		return nil, errors.New("database URL could not be parsed")
	}
	cfg.MaxConns = 5
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "5000" // milliseconds

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

// WithTx runs fn in one transaction: committed if fn returns nil, rolled back otherwise.
func WithTx(ctx context.Context, pool *pgxpool.Pool, fn func(*store.Queries) error) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return fn(store.New(tx))
	})
}
