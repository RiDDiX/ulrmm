// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package ingest

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

func TestListenUnixSocket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ingest.sock")
	// a socket left by a crash is replaced
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	stale.Close()
	ln, err := listen("unix:" + path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o660 {
		t.Fatalf("socket %v %v", info.Mode(), err)
	}
	ln.Close()
	// anything else at the path stays and nothing listens
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listen("unix:" + path); err == nil {
		t.Fatal("listened over a file")
	}
	if data, _ := os.ReadFile(path); string(data) != "keep" {
		t.Fatal("the file was removed")
	}
}

func TestServerLimits(t *testing.T) {
	s := newServer(nil)
	if s.ReadHeaderTimeout == 0 || s.ReadTimeout == 0 || s.WriteTimeout == 0 || s.IdleTimeout == 0 || s.MaxHeaderBytes == 0 {
		t.Fatalf("server without limits: %+v", s)
	}
	if slots != 32 {
		t.Fatalf("%d slots", slots)
	}
}

func TestServeWithoutListenAddress(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "nats-api.conf")
	// the file of an older create_natsapi_conf: no ingest fields
	os.WriteFile(conf, []byte(`{"key":"k","natsurl":"nats://x","user":"u","pass":"p","host":"h","port":5432,"dbname":"d","sslmode":"disable"}`), 0o600)
	log := logrus.New()
	log.SetOutput(io.Discard)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := Serve(ctx, log, conf); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(conf, []byte(`{"ingest_listen":"127.0.0.1:0","ingest_pubkey":"bad"}`), 0o600)
	if err := Serve(ctx, log, conf); err == nil {
		t.Fatal("served with a bad key")
	}
}

// The Django test test_ingest.TestIngestColumns checks the same file against
// the models.
func TestColumnsMatchTheSharedList(t *testing.T) {
	raw, err := os.ReadFile("../../api/ulrmm/imaging/testdata/ingest_columns.json")
	if err != nil {
		t.Fatal(err)
	}
	shared := map[string][]string{}
	if err := json.Unmarshal(raw, &shared); err != nil {
		t.Fatal(err)
	}
	for _, cols := range shared {
		sort.Strings(cols)
	}
	ours := map[string][]string{}
	for table, cols := range columns {
		ours[table] = append([]string{}, cols...)
		sort.Strings(ours[table])
	}
	if !reflect.DeepEqual(shared, ours) {
		t.Fatalf("columns differ:\nshared %v\ngo     %v", shared, ours)
	}
}
