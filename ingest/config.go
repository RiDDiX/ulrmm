// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package ingest takes the native backup blocks of the agents (contract
// backup-ent phase 1, S1): Django hands out a signed ingest token, nginx
// sends /imaging/ingest/ here, and each PUT stores one block file and its row.
package ingest

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const defaultConfigPath = "/rmm/api/ulrmm/nats-api.conf"

// Config is the part of nats-api.conf ("manage.py create_natsapi_conf") the
// block upload reads.
type Config struct {
	User    string `json:"user"`
	Pass    string `json:"pass"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	DBName  string `json:"dbname"`
	SSLMode string `json:"sslmode"`
	// "unix:<socket>" or "<address>:<port>"; empty: no listener
	Listen string `json:"ingest_listen"`
	// raw Ed25519 public key, standard base64
	PubKey  string `json:"ingest_pubkey"`
	Root    string `json:"imaging_root"`
	Reserve int64  `json:"imaging_reserve"`
}

func loadConfig(path string) (*Config, error) {
	if path == "" {
		path = defaultConfigPath
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	if err := json.Unmarshal(raw, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func pqQuote(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `'`, `\'`)
	return "'" + v + "'"
}

// dsn of the ingest pool; a block never waits long on a lock or a slow query
func (c *Config) dsn() string {
	return fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s statement_timeout=10000 lock_timeout=3000",
		pqQuote(c.Host), c.Port, pqQuote(c.User), pqQuote(c.Pass), pqQuote(c.DBName), pqQuote(c.SSLMode))
}
