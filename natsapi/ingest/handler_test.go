// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package ingest

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/sirupsen/logrus"
)

// fakeDB keeps the rows in memory; Insert has the ON CONFLICT semantics.
type fakeDB struct {
	mu        sync.Mutex
	closed    bool
	newBytes  int64
	blocks    map[string]*Block
	touched   []string
	corrupted []string
	insertErr error
	lookupErr error
	openErr   error
	othersErr error
	// called inside Open, Lookup and Insert, to hold requests at a point
	openHook, lookupHook, insertHook func()
	// runs under the lock after the row went in, as the commit
	commit func(f *fakeDB, b *Block) error
}

const otherTID = "0d6e1f2a-4b3c-4d5e-8f6a-7b8c9d0e1f2a"

func newFakeDB() *fakeDB { return &fakeDB{blocks: map[string]*Block{}} }

func (f *fakeDB) Open(_ context.Context, tid, img, dst string) (int64, string, error) {
	if f.openHook != nil {
		f.openHook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.openErr != nil {
		return 0, "", f.openErr
	}
	if f.closed || (tid != testTID && tid != otherTID) || img != testImg || dst != "images" {
		return 0, "", errClosed
	}
	return f.newBytes, "internet", nil
}

func (f *fakeDB) Lookup(_ context.Context, ns, digest string) (*Block, error) {
	if f.lookupHook != nil {
		f.lookupHook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lookupErr != nil {
		return nil, f.lookupErr
	}
	if b := f.blocks[ns+digest]; b != nil {
		c := *b
		return &c, nil
	}
	return nil, nil
}

func (f *fakeDB) Touch(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.touched = append(f.touched, id)
	return nil
}

// Others takes every row as one of a point; the map has no order
func (f *fakeDB) Others(_ context.Context, dst, id string) ([]Block, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.othersErr != nil {
		return nil, f.othersErr
	}
	var out []Block
	for _, b := range f.blocks {
		if b.Destination == dst && b.ID != id && len(out) < 3 {
			out = append(out, *b)
		}
	}
	return out, nil
}

func (f *fakeDB) Corrupt(_ context.Context, b *Block) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cur := f.blocks[b.Namespace+b.Digest]; cur != nil && cur.ID == b.ID {
		delete(f.blocks, b.Namespace+b.Digest)
		f.corrupted = append(f.corrupted, b.ID)
	}
	return nil
}

func (f *fakeDB) Insert(_ context.Context, b *Block, img string, limit int64) (bool, error) {
	if f.insertHook != nil {
		f.insertHook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.insertErr != nil {
		return false, f.insertErr
	}
	if f.blocks[b.Namespace+b.Digest] != nil {
		return false, nil
	}
	if f.closed || f.newBytes+b.StoredSize > limit {
		return false, errRefused
	}
	c := *b
	f.blocks[b.Namespace+b.Digest] = &c
	f.newBytes += b.StoredSize
	if f.commit != nil {
		if err := f.commit(f, &c); err != nil {
			return false, fmt.Errorf("%w: %w", errCommit, err)
		}
	}
	return true, nil
}

func (f *fakeDB) Core(context.Context) (coreRow, error) { return coreRow{}, errors.New("unused") }

type rig struct {
	key   *testKey
	db    *fakeDB
	store *testStoreEnv
	h     *Handler
	token string
}

func newRig(t *testing.T, slots int) *rig {
	t.Helper()
	r := &rig{key: newTestKey(t), db: newFakeDB(), store: newTestStore(t)}
	log := logrus.New()
	log.SetOutput(io.Discard)
	r.h = NewHandler(log, r.key.v, r.db, r.store.store, slots)
	r.token = r.key.mint(t, nil)
	return r
}

func blockURL(digest string, size int, codec string) string {
	return fmt.Sprintf("/imaging/ingest/%s/block/%s?size=%d&codec=%s", testTID, digest, size, codec)
}

func (r *rig) do(req *http.Request, token string) *httptest.ResponseRecorder {
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	return rec
}

func (r *rig) put(plain []byte, codec string, body []byte) *httptest.ResponseRecorder {
	return r.do(httptest.NewRequest(http.MethodPut, blockURL(hexSum(plain), len(plain), codec), bytes.NewReader(body)), r.token)
}

func zstdFrame(t *testing.T, plain []byte) []byte {
	t.Helper()
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		t.Fatal(err)
	}
	return enc.EncodeAll(plain, nil)
}

func gzipped(t *testing.T, plain []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write(plain)
	w.Close()
	return b.Bytes()
}

// ghsaFrame is the frame of GHSA-fpmh-frq8-7rj8: compress before 1.20.2
// panics on it with an index out of range.
func ghsaFrame() []byte {
	r := func(n int, b ...byte) []byte { return bytes.Repeat(b, n) }
	return slices.Concat(
		[]byte("\x28\xb5\x2f\xfd\x00\x38\x74\x06\x00\x42\xb8\x32\x0d\x1a\x00\x00\x00\x90\xaf\xfa\xff\x03\x00\x80\xff\x7f"),
		r(37, 0xa5, 0x94, 0x52, 0x4a, 0x29),
		[]byte("\xa5\x94\x12\x00\xad\x56\x03\xee\xff\xdf\xb3\x1a\x1c\x1a\x00\xe0\xff\x1f\x0f\xb1\x9c\x5a\xcf\x4d"+
			"\xe4\x1d\x7b\xab\x99\x5e\x01\x51\xa4\x73\xd8\xb1\xf3\x39\x4b\x67\xf6\xab\x1a\xab\x1a\xab\x1a"),
		r(1365, 0x8c, 0x31, 0xc6, 0x18, 0x63), []byte{0x8c, 0x31},
		r(1365, 0x63, 0x8c, 0x31, 0xc6, 0x18), []byte{0x63, 0x2c},
		r(1365, 0x31, 0xc6, 0x18, 0x63, 0x8c), []byte{0x31, 0x46},
		r(1365, 0x31, 0xc6, 0x18, 0x63, 0x8c), []byte{0x31, 0x06, 0x00},
	)
}

// blockFiles lists the files below the destination folder.
func (r *rig) blockFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	filepath.Walk(filepath.Join(r.store.root, "images"), func(path string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			files = append(files, path)
		}
		return nil
	})
	return files
}

func expect(t *testing.T, rec *httptest.ResponseRecorder, status int, body string) {
	t.Helper()
	if rec.Code != status || (body != "" && strings.TrimSpace(rec.Body.String()) != body) {
		t.Fatalf("answer %d %s, want %d %s", rec.Code, rec.Body.String(), status, body)
	}
}

func TestEncryptedStaging(t *testing.T) {
	r := newRig(t, 4)
	body := make([]byte, 80)
	copy(body, []byte("ULBK\x02\x01\x00\x01"))
	expect(t, r.put(body, "v2", body), 400, "")
	r.token = r.key.mint(t, func(h, c map[string]interface{}) { c["domain"] = strings.Repeat("0", 32); c["batch"] = true })
	expect(t, r.put(body, "none", body), 400, "")
	body[8] = 42
	expect(t, r.put(body, "v2", body), 422, "")
	body[8] = 0
	expect(t, r.put(body, "v2", body), 201, "")
	b := r.db.blocks[testNS+hexSum(body)]
	data, err := os.ReadFile(filepath.Join(r.store.root, "images", b.ID))
	if err != nil || !bytes.Equal(data, body) || b.Codec != "v2" {
		t.Fatal("staged envelope", err)
	}
	expect(t, r.put(body, "v2", body), 200, "")
}

func TestIngestStoresAndDedups(t *testing.T) {
	r := newRig(t, 4)
	plain := bytes.Repeat([]byte("dedup block "), 50000)
	frame := zstdFrame(t, plain)
	rec := r.put(plain, "zstd", frame)
	expect(t, rec, http.StatusCreated, fmt.Sprintf(`{"stored":%d}`, len(frame)))
	b := r.db.blocks[testNS+hexSum(plain)]
	if b == nil || b.Size != int64(len(plain)) || b.StoredSize != int64(len(frame)) || b.Codec != "zstd" ||
		b.Destination != "images" || b.NetworkMode != "internet" || !uuidRe.MatchString(b.ID) {
		t.Fatalf("row %+v", b)
	}
	if r.db.newBytes != int64(len(frame)) {
		t.Fatalf("new_bytes %d", r.db.newBytes)
	}
	file := filepath.Join(r.store.root, "images", b.ID[0:2], b.ID[2:4], b.ID)
	if data, err := os.ReadFile(file); err != nil || !bytes.Equal(data, frame) {
		t.Fatalf("stored bytes differ: %v", err)
	}
	// the same block again: 200, nothing stored, its grace refreshed
	rec = r.put(plain, "zstd", frame)
	expect(t, rec, http.StatusOK, `{"stored":0}`)
	if len(r.db.touched) != 1 || r.db.touched[0] != b.ID || len(r.blockFiles(t)) != 1 {
		t.Fatalf("touched %v, files %v", r.db.touched, r.blockFiles(t))
	}
	// another codec finds the same block: the namespace has no codec
	expect(t, r.put(plain, "gzip", gzipped(t, plain)), http.StatusOK, `{"stored":0}`)

	rec = r.do(httptest.NewRequest(http.MethodGet, "/imaging/ingest/"+testTID+"/stats", nil), r.token)
	var s Stats
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &s) != nil || s.Blocks != 3 || s.Bytes == 0 {
		t.Fatalf("stats %d %s", rec.Code, rec.Body.String())
	}
	for _, key := range []string{"blocks", "bytes", "ms_read", "ms_decode", "ms_write", "ms_db", "ms_max"} {
		if !strings.Contains(rec.Body.String(), `"`+key+`"`) {
			t.Errorf("stats without %s", key)
		}
	}
}

func TestIngestCodecs(t *testing.T) {
	r := newRig(t, 4)
	plain := []byte("gzip and none")
	expect(t, r.put(plain, "gzip", gzipped(t, plain)), http.StatusCreated, "")
	other := []byte("plain block")
	expect(t, r.put(other, "none", other), http.StatusCreated, fmt.Sprintf(`{"stored":%d}`, len(other)))

	// frames of the agent's encoder
	raw, err := os.ReadFile("../../api/ulrmm/imaging/testdata/zstd_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Size   int    `json:"size"`
		Sha256 string `json:"plain_sha256"`
		Frame  string `json:"frame_b64"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors) == 0 {
		t.Fatal(err)
	}
	for _, v := range vectors {
		frame, _ := base64.StdEncoding.DecodeString(v.Frame)
		out, err := decode("zstd", frame, v.Size)
		if err != nil || hexSum(out) != v.Sha256 {
			t.Fatalf("vector of %d bytes: %v", v.Size, err)
		}
		if _, err := decode("zstd", frame, v.Size-1); err == nil && v.Size > 1 {
			t.Fatalf("vector of %d bytes decoded into %d", v.Size, v.Size-1)
		}
	}
}

func TestDecodeRefuses(t *testing.T) {
	half := zstdFrame(t, []byte("half"))
	bomb := func() []byte {
		// a frame without content size that expands far beyond the block
		enc, _ := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithWindowSize(1<<20))
		var b bytes.Buffer
		enc.Reset(&b)
		enc.Write(make([]byte, blockSize))
		enc.Close()
		return b.Bytes()
	}()
	if h := (zstd.Header{}); h.Decode(bomb) != nil || h.HasFCS {
		t.Fatal("the bomb declares its size")
	}
	// a streamed frame of more than one block keeps its 8 MiB window
	wideData := bytes.Repeat([]byte("wide window "), 30000)
	wide := func() []byte {
		enc, _ := zstd.NewWriter(nil, zstd.WithWindowSize(8<<20))
		var b bytes.Buffer
		enc.Reset(&b)
		enc.Write(wideData)
		enc.Close()
		return b.Bytes()
	}()
	if h := (zstd.Header{}); h.Decode(wide) != nil || h.SingleSegment || h.WindowSize <= blockSize {
		t.Fatalf("the wide frame has a window of %d", h.WindowSize)
	}
	skippable := append([]byte{0x50, 0x2a, 0x4d, 0x18, 4, 0, 0, 0, 's', 'k', 'i', 'p'}, half...)
	gz := gzipped(t, []byte("half"))
	cases := []struct {
		name, codec string
		body        []byte
		size        int
	}{
		{"bomb", "zstd", bomb, 4096},
		{"window above a block", "zstd", wide, len(wideData)},
		{"two frames", "zstd", append(append([]byte{}, half...), half...), 8},
		{"trailing byte", "zstd", append(append([]byte{}, half...), 0), 4},
		{"skippable first", "zstd", skippable, 4},
		{"truncated", "zstd", half[:len(half)-1], 4},
		{"declared larger", "zstd", zstdFrame(t, []byte("ab")), 1},
		{"empty frame", "zstd", zstdFrame(t, nil), 1},
		{"junk", "zstd", []byte("junk"), 4},
		{"gzip longer", "gzip", gzipped(t, []byte("half and more")), 4},
		{"gzip shorter", "gzip", gz, 5},
		{"gzip trailing junk", "gzip", append(append([]byte{}, gz...), "junk"...), 4},
		{"gzip truncated", "gzip", gz[:len(gz)-4], 4},
		{"zstd as gzip", "gzip", half, 4},
		{"none longer", "none", []byte("halfx"), 4},
		{"unknown codec", "lz4", []byte("half"), 4},
	}
	for _, c := range cases {
		if _, err := decode(c.codec, c.body, c.size); err == nil {
			t.Errorf("%s: decoded", c.name)
		}
	}
	if out, err := decode("zstd", bomb, blockSize); err != nil || len(out) != blockSize {
		t.Fatalf("the same frame within the block: %v", err)
	}
}

func TestIngestAnswers(t *testing.T) {
	plain := []byte("answer block")
	digest := hexSum(plain)
	good := blockURL(digest, len(plain), "none")
	cases := []struct {
		name   string
		method string
		url    string
		body   []byte
		token  func(r *rig) string
		setup  func(r *rig)
		status int
		answer string
	}{
		{name: "no token", token: func(*rig) string { return "" }, status: 401},
		{name: "other transfer's token", token: func(r *rig) string {
			return r.key.mint(t, func(_, c map[string]interface{}) { c["tid"] = testImg })
		}, status: 401},
		{name: "expired token", token: func(r *rig) string {
			return r.key.mint(t, func(_, c map[string]interface{}) { c["exp"] = time.Now().Unix() - 120 })
		}, status: 401},
		{name: "closed", setup: func(r *rig) { r.db.closed = true }, status: 409, answer: `{"reason":"CLOSED"}`},
		{name: "quota", setup: func(r *rig) { r.db.newBytes = 1<<30 - 5 }, status: 507, answer: `{"reason":"QUOTA"}`},
		{name: "no space", setup: func(r *rig) { r.store.store.reserve = 1 << 62 }, status: 507, answer: `{"reason":"NO_SPACE"}`},
		{name: "other store", setup: func(r *rig) { r.store.core.StoreID = "store-2" }, status: 503, answer: `{"reason":"OTHER_STORE"}`},
		{name: "digest mismatch", url: blockURL(strings.Repeat("0", 64), len(plain), "none"), status: 422},
		{name: "size mismatch", url: blockURL(digest, len(plain)+1, "none"), status: 422},
		{name: "crafted zstd frame", url: blockURL(digest, blockSize, "zstd"), body: ghsaFrame(), status: 422},
		{name: "size zero", url: blockURL(digest, 0, "none"), status: 400},
		{name: "size above a block", url: blockURL(digest, blockSize+1, "none"), status: 400},
		{name: "unknown codec", url: blockURL(digest, len(plain), "lz4"), status: 400},
		{name: "no codec", url: fmt.Sprintf("/imaging/ingest/%s/block/%s?size=12", testTID, digest), status: 400},
		{name: "extra parameter", url: good + "&x=1", status: 400},
		{name: "size twice", url: good + "&size=12", status: 400},
		{name: "signed size", url: fmt.Sprintf("/imaging/ingest/%s/block/%s?size=+12&codec=none", testTID, digest), status: 400},
		{name: "body above the limit", body: make([]byte, maxBody+1), status: 413},
		{name: "upper-case digest", url: blockURL(strings.ToUpper(digest), len(plain), "none"), status: 404},
		{name: "no digest", url: "/imaging/ingest/" + testTID + "/block/", status: 404},
		{name: "trailing part", url: "/imaging/ingest/" + testTID + "/block/" + digest + "/x?size=12&codec=none", status: 404},
		{name: "other path", url: "/imaging/ingest/" + testTID + "/", status: 404},
		{name: "no transfer", url: "/imaging/ingest/", status: 404},
		{name: "GET a block", method: http.MethodGet, status: 405},
		{name: "POST a block", method: http.MethodPost, status: 405},
		{name: "PUT stats", method: http.MethodPut, url: "/imaging/ingest/" + testTID + "/stats", status: 405},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, 4)
			if c.setup != nil {
				c.setup(r)
			}
			method, url, body, token := http.MethodPut, good, plain, r.token
			if c.method != "" {
				method = c.method
			}
			if c.url != "" {
				url = c.url
			}
			if c.body != nil {
				body = c.body
			}
			if c.token != nil {
				token = c.token(r)
			}
			rec := r.do(httptest.NewRequest(method, url, bytes.NewReader(body)), token)
			expect(t, rec, c.status, c.answer)
			if c.status != 201 && len(r.blockFiles(t)) != 0 {
				t.Fatalf("files left: %v", r.blockFiles(t))
			}
			if strings.Contains(rec.Body.String(), r.store.root) {
				t.Fatal("the answer names a path")
			}
		})
	}
}

func TestIngestNeedsContentLength(t *testing.T) {
	r := newRig(t, 4)
	plain := []byte("chunked")
	req := httptest.NewRequest(http.MethodPut, blockURL(hexSum(plain), len(plain), "none"), bytes.NewReader(plain))
	req.ContentLength = -1
	expect(t, r.do(req, r.token), http.StatusBadRequest, "")
	// a body shorter than its Content-Length
	req = httptest.NewRequest(http.MethodPut, blockURL(hexSum(plain), len(plain), "none"), bytes.NewReader(plain[:3]))
	req.ContentLength = int64(len(plain))
	expect(t, r.do(req, r.token), http.StatusBadRequest, "")
	if len(r.blockFiles(t)) != 0 {
		t.Fatal("file left")
	}
}

func TestIngestRetiresAMissingOrShortFile(t *testing.T) {
	for _, damage := range []string{"missing", "short"} {
		t.Run(damage, func(t *testing.T) {
			r := newRig(t, 4)
			// the store still holds its other blocks
			other := []byte("other block")
			expect(t, r.put(other, "none", other), http.StatusCreated, "")
			plain := []byte("retired block")
			expect(t, r.put(plain, "none", plain), http.StatusCreated, "")
			old := *r.db.blocks[testNS+hexSum(plain)]
			path := filepath.Join(r.store.root, "images", old.ID[0:2], old.ID[2:4], old.ID)
			if damage == "missing" {
				os.Remove(path)
			} else {
				os.WriteFile(path, plain[:4], 0o600)
			}
			expect(t, r.put(plain, "none", plain), http.StatusCreated, "")
			now := r.db.blocks[testNS+hexSum(plain)]
			if len(r.db.corrupted) != 1 || r.db.corrupted[0] != old.ID || now.ID == old.ID {
				t.Fatalf("corrupted %v, row %+v", r.db.corrupted, now)
			}
		})
	}
	// a known digest with another length is refused, the row stays
	r := newRig(t, 4)
	plain := []byte("length")
	r.put(plain, "none", plain)
	r.db.blocks[testNS+hexSum(plain)].Size = 99
	expect(t, r.put(plain, "none", plain), http.StatusUnprocessableEntity, "")
	if len(r.db.corrupted) != 0 {
		t.Fatal("row retired")
	}
}

func TestIngestLostSubMountRetiresNothing(t *testing.T) {
	r := newRig(t, 4)
	plain, other := []byte("kept block"), []byte("other block")
	expect(t, r.put(plain, "none", plain), http.StatusCreated, "")
	expect(t, r.put(other, "none", other), http.StatusCreated, "")
	// the destination folder was a mount that went away: an empty folder
	dest := filepath.Join(r.store.root, "images")
	if err := os.Rename(dest, filepath.Join(r.store.root, "lost")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	expect(t, r.put(plain, "none", plain), http.StatusServiceUnavailable, `{"reason":"OTHER_STORE"}`)
	r.db.othersErr = errors.New("database down")
	expect(t, r.put(plain, "none", plain), http.StatusInternalServerError, "")
	if len(r.db.corrupted) != 0 || len(r.db.blocks) != 2 || len(r.blockFiles(t)) != 0 {
		t.Fatalf("corrupted %v, rows %d, files %v", r.db.corrupted, len(r.db.blocks), r.blockFiles(t))
	}
	// mounted again, the block is found
	r.db.othersErr = nil
	os.Remove(dest)
	if err := os.Rename(filepath.Join(r.store.root, "lost"), dest); err != nil {
		t.Fatal(err)
	}
	expect(t, r.put(plain, "none", plain), http.StatusOK, `{"stored":0}`)
}

func TestIngestParallelUploadsKeepOneFile(t *testing.T) {
	r := newRig(t, 4)
	// both requests look the block up before either inserts it
	var arrived sync.WaitGroup
	arrived.Add(2)
	r.db.lookupHook = func() { arrived.Done(); arrived.Wait() }
	plain := []byte("raced block")
	codes := make(chan int, 2)
	for i := 0; i < 2; i++ {
		go func() { codes <- r.put(plain, "none", plain).Code }()
	}
	a, b := <-codes, <-codes
	if a+b != http.StatusOK+http.StatusCreated {
		t.Fatalf("answers %d and %d", a, b)
	}
	if files := r.blockFiles(t); len(files) != 1 || filepath.Base(files[0]) != r.db.blocks[testNS+hexSum(plain)].ID {
		t.Fatalf("files %v", files)
	}
	if r.db.newBytes != int64(len(plain)) {
		t.Fatalf("new_bytes %d", r.db.newBytes)
	}
}

func TestIngestFailedInsertLeavesNoFile(t *testing.T) {
	r := newRig(t, 4)
	r.db.insertErr = errors.New("connection reset")
	plain := []byte("lost block")
	rec := r.put(plain, "none", plain)
	expect(t, rec, http.StatusInternalServerError, "")
	if files := r.blockFiles(t); len(files) != 0 {
		t.Fatalf("files %v", files)
	}
	if strings.Contains(rec.Body.String(), "connection reset") {
		t.Fatal("the answer carries the error")
	}
}

func TestIngestCommitErrorKeepsACommittedFile(t *testing.T) {
	boom := errors.New("connection reset")
	cases := []struct {
		name   string
		commit func(f *fakeDB, b *Block) error
		status int
		file   bool
	}{
		{"committed", func(*fakeDB, *Block) error { return boom }, http.StatusCreated, true},
		{"rolled back", func(f *fakeDB, b *Block) error {
			delete(f.blocks, b.Namespace+b.Digest)
			f.newBytes -= b.StoredSize
			return boom
		}, http.StatusInternalServerError, false},
		{"another upload's row", func(_ *fakeDB, b *Block) error { b.ID = otherTID; return boom }, http.StatusInternalServerError, false},
		{"unknown", func(f *fakeDB, _ *Block) error { f.lookupErr = boom; return boom }, http.StatusInternalServerError, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, 4)
			r.db.commit = c.commit
			plain := []byte("commit block")
			expect(t, r.put(plain, "none", plain), c.status, "")
			if files := r.blockFiles(t); (len(files) == 1) != c.file {
				t.Fatalf("files %v", files)
			}
		})
	}
}

func TestIngestBoundHoldsAtInsert(t *testing.T) {
	cases := []struct {
		name, answer string
		change       func(f *fakeDB)
		status       int
	}{
		{"quota", `{"reason":"QUOTA"}`, func(f *fakeDB) { f.newBytes = 1<<30 - 2 }, http.StatusInsufficientStorage},
		{"closed", `{"reason":"CLOSED"}`, func(f *fakeDB) { f.closed = true }, http.StatusConflict},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, 4)
			// another upload added its bytes or the point closed after the open check
			r.db.insertHook = func() { r.db.mu.Lock(); c.change(r.db); r.db.mu.Unlock() }
			plain := []byte("late block")
			expect(t, r.put(plain, "none", plain), c.status, c.answer)
			if len(r.blockFiles(t)) != 0 || len(r.db.blocks) != 0 {
				t.Fatalf("files %v, rows %v", r.blockFiles(t), r.db.blocks)
			}
		})
	}
}

func otherURL(plain []byte) string {
	return strings.Replace(blockURL(hexSum(plain), len(plain), "none"), testTID, otherTID, 1)
}

// idle starts a block upload that sends its headers and no body.
func idle(t *testing.T, srv *httptest.Server, path, token string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "PUT %s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Length: 4\r\n\r\n", path, token)
	return c
}

func send(url, token string, body []byte) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err == nil {
		resp.Body.Close()
	}
	return resp, err
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no %s", what)
		}
	}
}

func (r *rig) idleNow() bool {
	r.h.mu.Lock()
	defer r.h.mu.Unlock()
	return len(r.h.inflight) == 0 && len(r.h.bodies) == 0 && len(r.h.slots) == 0
}

func TestIngestIdleBodiesDoNotStarveOthers(t *testing.T) {
	r := newRig(t, 8)
	srv := httptest.NewServer(r.h)
	t.Cleanup(srv.Close)
	four := []byte("idle")
	for i := 0; i < perTransfer; i++ {
		idle(t, srv, blockURL(hexSum(four), 4, "none"), r.token)
	}
	waitFor(t, "idle bodies", func() bool { return len(r.h.bodies) == perTransfer })
	// one more upload of the same transfer is turned away at once
	plain := []byte("ninth")
	resp, err := send(srv.URL+blockURL(hexSum(plain), len(plain), "none"), r.token, plain)
	if err != nil || resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "1" {
		t.Fatalf("ninth upload: %v %v", resp, err)
	}
	// another transfer stores its block meanwhile
	other := r.key.mint(t, func(_, c map[string]interface{}) { c["tid"] = otherTID })
	start := time.Now()
	resp, err = send(srv.URL+otherURL(plain), other, plain)
	if err != nil || resp.StatusCode != http.StatusCreated || time.Since(start) > 2*time.Second {
		t.Fatalf("other transfer: %v %v after %v", resp, err, time.Since(start))
	}
}

func TestIngestBodiesInMemoryAreBounded(t *testing.T) {
	if n := cap(NewHandler(nil, nil, nil, nil, slots).bodies); n != 64 {
		t.Fatalf("%d bodies", n)
	}
	r := newRig(t, 1)
	srv := httptest.NewServer(r.h)
	t.Cleanup(srv.Close)
	four := []byte("idle")
	first := idle(t, srv, blockURL(hexSum(four), 4, "none"), r.token)
	idle(t, srv, blockURL(hexSum(four), 4, "none"), r.token)
	waitFor(t, "idle bodies", func() bool { return len(r.h.bodies) == 2 })
	// a third body waits for a place instead of being read into memory
	other := r.key.mint(t, func(_, c map[string]interface{}) { c["tid"] = otherTID })
	plain := []byte("third")
	codes := make(chan int, 1)
	go func() {
		resp, err := send(srv.URL+otherURL(plain), other, plain)
		if err != nil {
			codes <- -1
			return
		}
		codes <- resp.StatusCode
	}()
	select {
	case code := <-codes:
		t.Fatalf("answered %d while all bodies were taken", code)
	case <-time.After(300 * time.Millisecond):
	}
	first.Close()
	if code := <-codes; code != http.StatusCreated {
		t.Fatalf("answer %d", code)
	}
}

func TestIngestSlowBodyMeetsItsDeadline(t *testing.T) {
	r := newRig(t, 1)
	if w := r.h.readWindow(maxBody); w != 63*time.Second {
		t.Fatalf("read window of the largest block %v", w)
	}
	r.h.readBase = 300 * time.Millisecond
	srv := httptest.NewServer(r.h)
	t.Cleanup(srv.Close)
	four := []byte("slow")
	c := idle(t, srv, blockURL(hexSum(four), 4, "none"), r.token)
	start := time.Now()
	c.Write(four[:2])
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable || time.Since(start) < r.h.readWindow(4) {
		t.Fatalf("slow body: %v %v after %v", resp, err, time.Since(start))
	}
	waitFor(t, "free slots", r.idleNow)
	if len(r.blockFiles(t)) != 0 {
		t.Fatal("file left")
	}
	// the next upload is not held up
	resp, err = send(srv.URL+blockURL(hexSum(four), 4, "none"), r.token, four)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("next upload: %v %v", resp, err)
	}
}

func TestStatsAnswersBeforeTheFirstBlock(t *testing.T) {
	r := newRig(t, 1)
	stats := "/imaging/ingest/" + testTID + "/stats"
	expect(t, r.do(httptest.NewRequest(http.MethodGet, stats, nil), r.token), http.StatusOK,
		`{"blocks":0,"bytes":0,"ms_read":0,"ms_decode":0,"ms_write":0,"ms_db":0,"ms_max":0}`)
	other := newTestKey(t).mint(t, nil)
	expect(t, r.do(httptest.NewRequest(http.MethodGet, stats, nil), other), http.StatusUnauthorized, "")
}

func TestStatsProbesDatabaseAndStore(t *testing.T) {
	stats := "/imaging/ingest/" + testTID + "/stats"
	get := func(r *rig) *httptest.ResponseRecorder {
		return r.do(httptest.NewRequest(http.MethodGet, stats, nil), r.token)
	}
	r := newRig(t, 1)
	r.db.openErr = errors.New("password authentication failed")
	expect(t, get(r), http.StatusServiceUnavailable, `{"detail":"The store service cannot read its database."}`)

	r = newRig(t, 1)
	r.db.closed = true
	expect(t, get(r), http.StatusConflict, `{"reason":"CLOSED"}`)

	r = newRig(t, 1)
	if rec := get(r); rec.Code != http.StatusOK {
		t.Fatalf("healthy %d", rec.Code)
	}
	// the store went away, the core row stays cached
	if err := os.Remove(filepath.Join(r.store.root, marker)); err != nil {
		t.Fatal(err)
	}
	expect(t, get(r), http.StatusServiceUnavailable, `{"reason":"OTHER_STORE"}`)
	if r.store.reads != 1 {
		t.Fatalf("core row read %d times", r.store.reads)
	}
}

func TestIngestRequestsWaitForASlot(t *testing.T) {
	r := newRig(t, 1)
	release := make(chan struct{})
	entered := make(chan struct{}, 2)
	// a slot covers decode, write and insert
	r.db.insertHook = func() { entered <- struct{}{}; <-release }
	codes := make(chan int, 2)
	for _, text := range []string{"first", "second"} {
		plain := []byte(text)
		go func() { codes <- r.put(plain, "none", plain).Code }()
	}
	<-entered
	select {
	case <-entered:
		t.Fatal("a second request ran beside the first")
	case code := <-codes:
		t.Fatalf("a request was answered %d while waiting", code)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if a, b := <-codes, <-codes; a != http.StatusCreated || b != http.StatusCreated {
		t.Fatalf("answers %d and %d", a, b)
	}
}

func TestStatsPrune(t *testing.T) {
	r := newRig(t, 4)
	r.h.stats["old"] = &sums{seen: time.Now().Add(-2 * statsIdle)}
	r.h.stats["new"] = &sums{seen: time.Now()}
	r.h.prune()
	if _, ok := r.h.stats["old"]; ok || r.h.stats["new"] == nil {
		t.Fatalf("stats %v", r.h.stats)
	}
}
