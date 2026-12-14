// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package ingest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

const slots = 32

// listen opens "unix:<path>" as a socket nginx (group www-data, the
// service's group) can reach like ulrmm.sock, or a TCP address.
func listen(addr string) (net.Listener, error) {
	path, ok := strings.CutPrefix(addr, "unix:")
	if !ok {
		return net.Listen("tcp", addr)
	}
	// a socket left by a crash; anything else at that path stays
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func newServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		// nginx gives a block 120 s each way; a block body gets its own,
		// shorter read window (Handler.readBody)
		ReadTimeout:    120 * time.Second,
		WriteTimeout:   120 * time.Second,
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
}

// Serve runs the block upload until ctx ends. Without a listen address or
// key it does nothing: the agents keep the serial upload through Django.
func Serve(ctx context.Context, log *logrus.Logger, cfgPath string) error {
	c, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	if c.Listen == "" {
		log.Infoln("ingest: no listen address in the config, block upload off")
		return nil
	}
	tokens, err := NewVerifier(c.PubKey)
	if err != nil {
		return err
	}
	db, err := openDB(c)
	if err != nil {
		return err
	}
	defer db.db.Close()
	h := NewHandler(log, tokens, db, NewStore(c.Root, c.Reserve, db.Core), slots)
	ln, err := listen(c.Listen)
	if err != nil {
		return err
	}
	srv := newServer(h)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	log.Infof("ingest: listening on %s", c.Listen)

	tick := time.NewTicker(10 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			h.prune()
		case err := <-done:
			return err
		case <-ctx.Done():
			stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := srv.Shutdown(stop); err != nil && !errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			return nil
		}
	}
}
