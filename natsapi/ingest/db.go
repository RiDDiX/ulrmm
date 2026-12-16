// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package ingest

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "github.com/lib/pq"
)

// columns names every table and column the queries below use. A Django test
// checks api/ulrmm/imaging/testdata/ingest_columns.json against the models,
// a Go test checks this list against that file.
var columns = map[string][]string{
	"core_coresettings":  {"id", "imaging_root", "imaging_store_fs", "imaging_store_id"},
	"imaging_backuprun":  {"counters", "id"},
	"imaging_image":      {"destination", "id", "native", "network_mode", "new_bytes", "reason", "status", "updated_at"},
	"imaging_imageblock": {"codec", "created_at", "destination", "digest", "id", "namespace", "network_mode", "size", "stored_size"},
	"imaging_imagepart":  {"block_id", "image_id"},
	"imaging_transfer":   {"completed_at", "direction", "expires_at", "id", "image_id", "run_id"},
}

const (
	// the transfer may upload: blocks.capture accepts parts only while uploading
	qOpen = `SELECT i.new_bytes, i.network_mode FROM imaging_transfer t
JOIN imaging_image i ON i.id = t.image_id
WHERE t.id = $1 AND i.id = $2 AND i.destination = $3 AND t.direction = 'capture'
AND t.completed_at IS NULL AND t.expires_at > now() AND i.status = 'uploading'
AND i.native IS NOT NULL AND i.network_mode <> 'internal'`
	qBlock = `SELECT id::text, destination, size, stored_size FROM imaging_imageblock
WHERE namespace = $1 AND digest = $2`
	qTouch = `UPDATE imaging_imageblock SET created_at = now() WHERE id = $1`
	// blocks.store_holds: the newest other blocks of points in the destination
	qOthers = `SELECT b.id::text, b.stored_size FROM imaging_imageblock b
WHERE b.destination = $1 AND b.id <> $2 AND b.namespace NOT LIKE 'corrupt/%'
AND EXISTS (SELECT 1 FROM imaging_imagepart p WHERE p.block_id = b.id)
ORDER BY b.created_at DESC LIMIT 3`
	// blocks.report_corrupt_dependency: the row leaves the namespace, then the
	// verified points that use it fail
	qCorrupt = `UPDATE imaging_imageblock SET namespace = 'corrupt/' || id::text
WHERE id = $1 AND namespace = $2`
	qInvalidate = `UPDATE imaging_image SET status = 'failed', reason = $2, updated_at = now()
WHERE status = 'verified' AND id IN (SELECT image_id FROM imaging_imagepart WHERE block_id = $1)`
	qInsert = `INSERT INTO imaging_imageblock
(id, created_at, network_mode, namespace, destination, digest, size, stored_size, codec)
VALUES ($1, now(), $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (namespace, digest) DO NOTHING`
	// Count only committed inserts, in the same round trip and lock order
	// (image, run) as Django. Old transfers need no run or accumulator.
	qAddBytes = `WITH added AS (
  UPDATE imaging_image SET new_bytes = new_bytes + $2
  WHERE id = $1 AND status = 'uploading' AND new_bytes + $2 <= $3 RETURNING id
), metered AS (
  UPDATE imaging_backuprun r SET counters = jsonb_set(counters, '{_ingest}',
    (counters->'_ingest') || jsonb_build_object(
      'blocks', (counters#>>'{_ingest,blocks}')::bigint + 1,
      'bytes', (counters#>>'{_ingest,bytes}')::bigint + $2,
      'write_ns', (counters#>>'{_ingest,write_ns}')::bigint + $5::bigint,
      'sync_ns', (counters#>>'{_ingest,sync_ns}')::bigint + $6::bigint))
  FROM imaging_transfer t JOIN added a ON a.id = t.image_id
  WHERE t.id = $4 AND r.id = t.run_id AND counters ? '_ingest'
) SELECT EXISTS(SELECT 1 FROM added)`
	qCore = `SELECT imaging_root, imaging_store_id, imaging_store_fs FROM core_coresettings ORDER BY id LIMIT 1`

	corruptReason = "A required backup block is missing or corrupt."
)

var (
	errClosed = errors.New("transfer closed")
	// the point stopped uploading or reached its limit; the row was rolled back
	errRefused = errors.New("new bytes refused")
	// the outcome of the commit is unknown
	errCommit = errors.New("commit failed")
)

// Block is a row of imaging_imageblock with the measurements for Insert.
type Block struct {
	ID                  string
	NetworkMode         string
	Namespace           string
	Destination         string
	Digest              string
	Size                int64
	StoredSize          int64
	Codec               string
	transferID          string
	writeTime, syncTime time.Duration
}

// DB is what the handler needs from PostgreSQL.
type DB interface {
	// Open: new_bytes and network mode of an image whose transfer may upload, else errClosed
	Open(ctx context.Context, tid, img, dst string) (int64, string, error)
	// Lookup: the block of (namespace, digest), nil when there is none
	Lookup(ctx context.Context, ns, digest string) (*Block, error)
	Touch(ctx context.Context, id string) error
	// Others: id and stored size of at most three newest other blocks of
	// points in destination dst
	Others(ctx context.Context, dst, id string) ([]Block, error)
	Corrupt(ctx context.Context, b *Block) error
	// Insert adds the row and its stored size to the image's new_bytes in one
	// transaction; false when another upload inserted the digest first,
	// errRefused when new_bytes would pass limit or the image left uploading,
	// errCommit when the commit failed
	Insert(ctx context.Context, b *Block, img string, limit int64) (bool, error)
	Core(ctx context.Context) (coreRow, error)
}

type pgDB struct{ db *sql.DB }

func openDB(c *Config) (*pgDB, error) {
	db, err := sql.Open("postgres", c.dsn())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	db.SetConnMaxIdleTime(5 * time.Minute)
	return &pgDB{db: db}, nil
}

func (p *pgDB) Open(ctx context.Context, tid, img, dst string) (int64, string, error) {
	var n int64
	var mode string
	err := p.db.QueryRowContext(ctx, qOpen, tid, img, dst).Scan(&n, &mode)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", errClosed
	}
	return n, mode, err
}

func (p *pgDB) Lookup(ctx context.Context, ns, digest string) (*Block, error) {
	b := &Block{Namespace: ns, Digest: digest}
	err := p.db.QueryRowContext(ctx, qBlock, ns, digest).Scan(&b.ID, &b.Destination, &b.Size, &b.StoredSize)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}

func (p *pgDB) Touch(ctx context.Context, id string) error {
	_, err := p.db.ExecContext(ctx, qTouch, id)
	return err
}

func (p *pgDB) Others(ctx context.Context, dst, id string) ([]Block, error) {
	rows, err := p.db.QueryContext(ctx, qOthers, dst, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Block
	for rows.Next() {
		b := Block{Destination: dst}
		if err := rows.Scan(&b.ID, &b.StoredSize); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (p *pgDB) Corrupt(ctx context.Context, b *Block) error {
	res, err := p.db.ExecContext(ctx, qCorrupt, b.ID, b.Namespace)
	if err != nil {
		return err
	}
	// a second statement, like the on_commit of Python: no image lock is
	// taken while the block row is changed
	if n, _ := res.RowsAffected(); n == 1 {
		_, err = p.db.ExecContext(ctx, qInvalidate, b.ID, corruptReason)
	}
	return err
}

func (p *pgDB) Insert(ctx context.Context, b *Block, img string, limit int64) (bool, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, qInsert, b.ID, b.NetworkMode, b.Namespace, b.Destination, b.Digest, b.Size, b.StoredSize, b.Codec)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	var added bool
	err = tx.QueryRowContext(ctx, qAddBytes, img, b.StoredSize, limit, b.transferID,
		b.writeTime.Nanoseconds(), b.syncTime.Nanoseconds()).Scan(&added)
	if err != nil || !added {
		// the rollback takes the row along: no part can reference it yet
		return false, cmp.Or(err, errRefused)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("%w: %w", errCommit, err)
	}
	return true, nil
}

func (p *pgDB) Core(ctx context.Context) (coreRow, error) {
	c := coreRow{}
	err := p.db.QueryRowContext(ctx, qCore).Scan(&c.Root, &c.StoreID, &c.StoreFS)
	return c, err
}

// newUUID is a random (version 4) uuid, as Django's uuid.uuid4 default.
func newUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
