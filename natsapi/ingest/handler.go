// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/sirupsen/logrus"
)

const (
	blockSize = 2 << 20
	maxBody   = blockSize + 65536
	prefix    = "/imaging/ingest/"
	slow      = time.Second
	statsIdle = time.Hour
	// twice the default streams of a transfer; more get 429, which the agent retries
	perTransfer = 8
	bodyRate    = 64 << 10
)

var (
	errCodec = errors.New("block encoding invalid")
	sizeRe   = regexp.MustCompile(`^[0-9]{1,8}$`)
	// within the block caps blocks.py _zstd reads it back with
	zstdDec = func() *zstd.Decoder {
		d, err := zstd.NewReader(nil,
			zstd.WithDecoderMaxWindow(blockSize),
			zstd.WithDecoderMaxMemory(blockSize),
			zstd.WithDecodeAllCapLimit(true))
		if err != nil {
			panic(err)
		}
		return d
	}()
)

// Stats are the sums of one transfer's block uploads since nats-api started.
type Stats struct {
	Blocks   int64 `json:"blocks"`
	Bytes    int64 `json:"bytes"`
	MsRead   int64 `json:"ms_read"`
	MsDecode int64 `json:"ms_decode"`
	MsWrite  int64 `json:"ms_write"`
	MsDB     int64 `json:"ms_db"`
	MsMax    int64 `json:"ms_max"`
}

// sums keeps the durations unrounded: a decode takes well under 1 ms
type sums struct {
	blocks, bytes                  int64
	read, decode, write, db, worst time.Duration
	seen                           time.Time
}

func (s *sums) stats() Stats {
	return Stats{
		Blocks: s.blocks, Bytes: s.bytes,
		MsRead: s.read.Milliseconds(), MsDecode: s.decode.Milliseconds(),
		MsWrite: s.write.Milliseconds(), MsDB: s.db.Milliseconds(), MsMax: s.worst.Milliseconds(),
	}
}

// Handler serves /imaging/ingest/.
type Handler struct {
	log    *logrus.Logger
	tokens *Verifier
	db     DB
	store  *Store
	// decode, file write and insert of a read body; requests beyond the slots
	// wait for one, they are not refused
	slots chan struct{}
	// bodies in memory: being read, waiting for a slot or in one
	bodies chan struct{}
	// the start of every body's read window
	readBase time.Duration

	mu       sync.Mutex
	stats    map[string]*sums
	inflight map[string]int
}

func NewHandler(log *logrus.Logger, tokens *Verifier, db DB, store *Store, slots int) *Handler {
	return &Handler{log: log, tokens: tokens, db: db, store: store,
		slots: make(chan struct{}, slots), bodies: make(chan struct{}, 2*slots), readBase: 30 * time.Second,
		stats: map[string]*sums{}, inflight: map[string]int{}}
}

func answer(w http.ResponseWriter, status int, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func detail(w http.ResponseWriter, status int, text string) {
	answer(w, status, map[string]string{"detail": text})
}

func reason(w http.ResponseWriter, status int, code string) {
	answer(w, status, map[string]string{"reason": code})
}

// route splits /imaging/ingest/<transfer>/block/<sha256> and
// /imaging/ingest/<transfer>/stats; kind is "" for anything else.
func route(path string) (tid, digest, kind string) {
	rest, ok := strings.CutPrefix(path, prefix)
	if !ok {
		return "", "", ""
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || !uuidRe.MatchString(parts[0]) {
		return "", "", ""
	}
	switch {
	case len(parts) == 3 && parts[1] == "block" && digestRe.MatchString(parts[2]):
		return parts[0], parts[2], "block"
	case len(parts) == 2 && parts[1] == "stats":
		return parts[0], "", "stats"
	}
	return "", "", ""
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tid, digest, kind := route(r.URL.Path)
	if kind == "" {
		detail(w, http.StatusNotFound, "Not found.")
		return
	}
	if want := map[string]string{"block": http.MethodPut, "stats": http.MethodGet}[kind]; r.Method != want {
		w.Header().Set("Allow", want)
		detail(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	claims, err := h.tokens.Verify(bearer, tid)
	if !ok || err != nil {
		detail(w, http.StatusUnauthorized, "The ingest token is invalid or expired.")
		return
	}
	if kind == "stats" {
		h.statsAnswer(w, r, claims)
		return
	}
	h.put(w, r, claims, digest)
}

// statsAnswer is the agent's probe before the first block: the sums answer
// only while the database and the store answer as an upload needs them.
func (h *Handler) statsAnswer(w http.ResponseWriter, r *http.Request, c *Claims) {
	ctx := r.Context()
	if _, _, err := h.db.Open(ctx, c.TID, c.Img, c.Dst); errors.Is(err, errClosed) {
		reason(w, http.StatusConflict, "CLOSED")
		return
	} else if err != nil {
		h.log.Errorf("ingest %s: stats: open: %v", c.TID, err)
		detail(w, http.StatusServiceUnavailable, "The store service cannot read its database.")
		return
	}
	if err := h.store.Check(ctx); err != nil {
		reason(w, http.StatusServiceUnavailable, "OTHER_STORE")
		return
	}
	h.mu.Lock()
	s := Stats{}
	if p := h.stats[c.TID]; p != nil {
		s = p.stats()
	}
	h.mu.Unlock()
	answer(w, http.StatusOK, s)
}

// take waits for a place in sem; false when the request ended first.
func take(ctx context.Context, sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

// enter counts an upload of the transfer, at most perTransfer at once: one
// token holder cannot fill the bodies of every device.
func (h *Handler) enter(tid string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.inflight[tid] >= perTransfer {
		return false
	}
	h.inflight[tid]++
	return true
}

func (h *Handler) leave(tid string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.inflight[tid]--; h.inflight[tid] <= 0 {
		delete(h.inflight, tid)
	}
}

// readBody fills dst within the read window: a body must arrive at 64 KiB/s
// after a 30 s start, so 30 s plus 1 s per 64 KiB of Content-Length (63 s for
// the largest block). Then the deadline goes, so the work after the read is
// not cut off by it. A nil dst drains the body.
func (h *Handler) readBody(w http.ResponseWriter, r *http.Request, length int64, dst []byte) error {
	rc := http.NewResponseController(w)
	// only the recorder of the tests has no connection deadline
	if err := rc.SetReadDeadline(time.Now().Add(h.readWindow(length))); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	var err error
	if dst == nil {
		_, err = io.CopyN(io.Discard, r.Body, length)
	} else {
		_, err = io.ReadFull(r.Body, dst)
	}
	if err == nil {
		if err = rc.SetReadDeadline(time.Time{}); errors.Is(err, http.ErrNotSupported) {
			err = nil
		}
	}
	return err
}

func (h *Handler) readWindow(length int64) time.Duration {
	return h.readBase + time.Duration((length+bodyRate-1)/bodyRate)*time.Second
}

// unread answers a body that did not arrive: too slow is worth another try.
func unread(w http.ResponseWriter, err error) (int, int64) {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		detail(w, http.StatusServiceUnavailable, "The block arrived too slowly, try again.")
		return http.StatusServiceUnavailable, 0
	}
	detail(w, http.StatusBadRequest, "Incomplete block.")
	return http.StatusBadRequest, 0
}

type timing struct{ read, decode, write, db time.Duration }

func since(d *time.Duration, start time.Time) { *d += time.Since(start) }

func (h *Handler) put(w http.ResponseWriter, r *http.Request, c *Claims, digest string) {
	start := time.Now()
	t := &timing{}
	status, received := h.upload(w, r, c, digest, t)
	total := time.Since(start)
	if total >= slow {
		h.log.Warnf("ingest %s: block took %d ms (read %d, decode %d, write %d, db %d), answer %d",
			c.TID, total.Milliseconds(), t.read.Milliseconds(), t.decode.Milliseconds(),
			t.write.Milliseconds(), t.db.Milliseconds(), status)
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.stats[c.TID]
	if s == nil {
		s = &sums{}
		h.stats[c.TID] = s
	}
	s.blocks++
	s.bytes += received
	s.read += t.read
	s.decode += t.decode
	s.write += t.write
	s.db += t.db
	s.worst = max(s.worst, total)
	s.seen = time.Now()
}

// prune drops the sums of transfers without an upload for an hour.
func (h *Handler) prune() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for tid, s := range h.stats {
		if time.Since(s.seen) > statsIdle {
			delete(h.stats, tid)
		}
	}
}

// upload runs the steps of contract 2.4 and answers; it returns the status
// and the body bytes received.
func (h *Handler) upload(w http.ResponseWriter, r *http.Request, c *Claims, digest string, t *timing) (int, int64) {
	fail := func(status int, text string) (int, int64) {
		detail(w, status, text)
		return status, 0
	}
	q, err := parseQuery(r.URL.RawQuery)
	if err != nil {
		return fail(http.StatusBadRequest, "Send size and codec once each.")
	}
	codec := q["codec"]
	if !sizeRe.MatchString(q["size"]) || (c.Domain == "" && codec != "zstd" && codec != "gzip" && codec != "none") || (c.Domain != "" && codec != "v2") {
		return fail(http.StatusBadRequest, "Invalid block length or codec.")
	}
	size, _ := strconv.Atoi(q["size"])
	if size < 1 || size > blockSize {
		return fail(http.StatusBadRequest, "Invalid block length or codec.")
	}
	length := r.ContentLength
	if length <= 0 {
		return fail(http.StatusBadRequest, "Content-Length is required.")
	}
	if length > maxBody {
		return fail(http.StatusRequestEntityTooLarge, "An encoded block is at most 2 MiB + 64 KiB.")
	}
	if !h.enter(c.TID) {
		w.Header().Set("Retry-After", "1")
		return fail(http.StatusTooManyRequests, "Too many blocks of this backup at once, try again.")
	}
	defer h.leave(c.TID)
	ctx := r.Context()

	step := time.Now()
	newBytes, mode, err := h.db.Open(ctx, c.TID, c.Img, c.Dst)
	since(&t.db, step)
	if errors.Is(err, errClosed) {
		reason(w, http.StatusConflict, "CLOSED")
		return http.StatusConflict, 0
	}
	if err != nil {
		return h.internal(w, c, "open", err)
	}
	if newBytes+length > c.Max {
		reason(w, http.StatusInsufficientStorage, "QUOTA")
		return http.StatusInsufficientStorage, 0
	}

	step = time.Now()
	known, err := h.db.Lookup(ctx, c.NS, digest)
	since(&t.db, step)
	if err != nil {
		return h.internal(w, c, "lookup", err)
	}
	if known != nil {
		if known.Size != int64(size) {
			return fail(http.StatusUnprocessableEntity, "Block length differs.")
		}
		n, err := h.store.Size(ctx, known.Destination, known.ID)
		if errors.Is(err, os.ErrNotExist) {
			held, herr := h.storeHolds(ctx, known)
			if herr != nil {
				return h.internal(w, c, "others", herr)
			}
			if !held {
				err = errOtherStore
			}
		}
		if errors.Is(err, errOtherStore) {
			reason(w, http.StatusServiceUnavailable, "OTHER_STORE")
			return http.StatusServiceUnavailable, 0
		}
		if err == nil && n == known.StoredSize {
			step = time.Now()
			err = h.db.Touch(ctx, known.ID)
			since(&t.db, step)
			if err != nil {
				return h.internal(w, c, "touch", err)
			}
			step = time.Now()
			err = h.readBody(w, r, length, nil)
			since(&t.read, step)
			if err != nil {
				return unread(w, err)
			}
			answer(w, http.StatusOK, map[string]int64{"stored": 0})
			return http.StatusOK, length
		}
		// missing, damaged or of another length: retired like in parts/
		step = time.Now()
		err = h.db.Corrupt(ctx, known)
		since(&t.db, step)
		if err != nil {
			return h.internal(w, c, "corrupt", err)
		}
	}

	// the body is read before a slot is taken: a slot covers only decode,
	// file write and insert, so a slow or idle sender holds none
	if !take(ctx, h.bodies) {
		return 0, 0
	}
	defer func() { <-h.bodies }()
	step = time.Now()
	body := make([]byte, length)
	err = h.readBody(w, r, length, body)
	since(&t.read, step)
	if err != nil {
		return unread(w, err)
	}
	if !take(ctx, h.slots) {
		return 0, 0
	}
	defer func() { <-h.slots }()

	step = time.Now()
	var ok bool
	if c.Domain != "" {
		// The signed token permits staging only. Django authenticates the
		// envelope and recomputes the keyed id before publishing a reference.
		ok = len(body) > 72 && string(body[:4]) == "ULBK" && body[4] == 2 && body[5] == 1 &&
			body[6] <= 2 && body[7] == 1 && hex.EncodeToString(body[8:24]) == c.Domain
	} else {
		plain, err := decode(codec, body, size)
		ok = err == nil && hexSum(plain) == digest
	}
	since(&t.decode, step)
	if !ok {
		return fail(http.StatusUnprocessableEntity, "Invalid block digest or encoding.")
	}

	id, err := newUUID()
	if err != nil {
		return h.internal(w, c, "uuid", err)
	}
	step = time.Now()
	written, err := h.store.write(ctx, c.Dst, id, body, c.Batch)
	since(&t.write, step)
	switch {
	case errors.Is(err, errNoSpace):
		reason(w, http.StatusInsufficientStorage, "NO_SPACE")
		return http.StatusInsufficientStorage, 0
	case err != nil:
		reason(w, http.StatusServiceUnavailable, "OTHER_STORE")
		return http.StatusServiceUnavailable, 0
	}

	step = time.Now()
	// a cancelled request must not leave a file behind: the row goes in or the file goes
	bg := context.WithoutCancel(ctx)
	inserted, err := h.db.Insert(bg, &Block{
		ID: id, NetworkMode: mode, Namespace: c.NS, Destination: c.Dst, Digest: digest,
		Size: int64(size), StoredSize: length, Codec: codec,
		transferID: c.TID, writeTime: written.writeTime, syncTime: written.syncTime,
	}, c.Img, c.Max)
	since(&t.db, step)
	switch {
	case errors.Is(err, errRefused):
		// closed or at its bound since it was opened; the row was rolled back
		written.Remove()
		_, _, err = h.db.Open(bg, c.TID, c.Img, c.Dst)
		if errors.Is(err, errClosed) {
			reason(w, http.StatusConflict, "CLOSED")
			return http.StatusConflict, 0
		}
		if err != nil {
			return h.internal(w, c, "reopen", err)
		}
		reason(w, http.StatusInsufficientStorage, "QUOTA")
		return http.StatusInsufficientStorage, 0
	case errors.Is(err, errCommit):
		// the commit may have gone through: the file goes only when no row of
		// it exists; if that is unknown it stays for the daily file sweep
		known, lerr := h.db.Lookup(bg, c.NS, digest)
		switch {
		case lerr != nil:
			written.Keep()
		case known != nil && known.ID == id:
			written.Keep()
			answer(w, http.StatusCreated, map[string]int64{"stored": length})
			return http.StatusCreated, length
		default:
			written.Remove()
		}
		return h.internal(w, c, "commit", err)
	case err != nil:
		written.Remove()
		return h.internal(w, c, "insert", err)
	}
	if !inserted {
		// another upload stored the same block first
		written.Remove()
		answer(w, http.StatusOK, map[string]int64{"stored": 0})
		return http.StatusOK, length
	}
	written.Keep()
	answer(w, http.StatusCreated, map[string]int64{"stored": length})
	return http.StatusCreated, length
}

// storeHolds is blocks.store_holds: a missing file retires its block only
// while the destination holds one of the newest other blocks stored there. A
// sub-mount that went away leaves an empty folder, which is no damage.
func (h *Handler) storeHolds(ctx context.Context, b *Block) (bool, error) {
	others, err := h.db.Others(ctx, b.Destination, b.ID)
	if err != nil || len(others) == 0 {
		return err == nil, err
	}
	for _, o := range others {
		if n, err := h.store.Size(ctx, b.Destination, o.ID); err == nil && n == o.StoredSize {
			return true, nil
		}
	}
	return false, nil
}

func (h *Handler) internal(w http.ResponseWriter, c *Claims, what string, err error) (int, int64) {
	h.log.Errorf("ingest %s: %s: %v", c.TID, what, err)
	detail(w, http.StatusInternalServerError, "The block could not be stored, try again.")
	return http.StatusInternalServerError, 0
}

// parseQuery takes size and codec, each exactly once and nothing else.
func parseQuery(raw string) (map[string]string, error) {
	out := map[string]string{}
	for _, pair := range strings.Split(raw, "&") {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || (k != "size" && k != "codec") || out[k] != "" || v == "" {
			return nil, errCodec
		}
		out[k] = v
	}
	return out, nil
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// decode returns the plain block of exactly size bytes, never decoding more
// than size bytes; anything blocks.decode would refuse is errCodec.
func decode(codec string, body []byte, size int) ([]byte, error) {
	switch codec {
	case "none":
		if len(body) != size {
			return nil, errCodec
		}
		return body, nil
	case "gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, errCodec
		}
		// ReadFrom grows a buffer with less than MinRead free
		out := bytes.NewBuffer(make([]byte, 0, size+1+bytes.MinRead))
		if _, err := out.ReadFrom(io.LimitReader(zr, int64(size)+1)); err != nil || out.Len() != size {
			return nil, errCodec
		}
		return out.Bytes(), nil
	case "zstd":
		if !oneFrame(body, size) {
			return nil, errCodec
		}
		out, err := zstdDec.DecodeAll(body, make([]byte, 0, size))
		if err != nil || len(out) != size {
			return nil, errCodec
		}
		return out, nil
	}
	return nil, errCodec
}

// oneFrame: body is exactly one zstd frame without dictionary, its window at
// most one block and a declared content size within 1..size.
func oneFrame(b []byte, size int) bool {
	var h zstd.Header
	rest, err := h.DecodeAndStrip(b)
	if err != nil || h.Skippable || h.DictionaryID != 0 ||
		(!h.SingleSegment && h.WindowSize > blockSize) ||
		(h.HasFCS && (h.FrameContentSize < 1 || h.FrameContentSize > uint64(size))) {
		return false
	}
	for {
		if len(rest) < 3 {
			return false
		}
		bh := uint32(rest[0]) | uint32(rest[1])<<8 | uint32(rest[2])<<16
		rest = rest[3:]
		n := int(bh >> 3)
		switch (bh >> 1) & 3 {
		case 1: // RLE: one byte
			n = 1
		case 3: // reserved
			return false
		}
		if len(rest) < n {
			return false
		}
		rest = rest[n:]
		if bh&1 == 1 {
			break
		}
	}
	if h.HasCheckSum {
		if len(rest) < 4 {
			return false
		}
		rest = rest[4:]
	}
	return len(rest) == 0
}
