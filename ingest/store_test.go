// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package ingest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const blockID = "3f2a9c1e-0b4d-4e6f-8a1b-2c3d4e5f6a7b"

type testStoreEnv struct {
	root  string
	core  coreRow
	reads int
	store *Store
}

// newTestStore is a store root as Django's claim leaves it: private, the
// marker with the store id, the file system id recorded.
func newTestStore(t *testing.T) *testStoreEnv {
	t.Helper()
	root := t.TempDir()
	// TempDir makes 0777 minus the umask; a store is 0700
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, marker), []byte("store-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Open(root, dirFlags, 0)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := fsid(fd)
	syscall.Close(fd)
	if err != nil {
		t.Fatal(err)
	}
	e := &testStoreEnv{root: root, core: coreRow{Root: root, StoreID: "store-1", StoreFS: fs}}
	e.store = NewStore("", 0, func(context.Context) (coreRow, error) {
		e.reads++
		return e.core, nil
	})
	return e
}

func (e *testStoreEnv) write(t *testing.T) error {
	t.Helper()
	w, err := e.store.Write(context.Background(), "images", blockID, []byte("block"))
	if err == nil {
		w.Keep()
	}
	return err
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestStoreWritesTheFanOutLayout(t *testing.T) {
	e := newTestStore(t)
	if err := e.write(t); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(e.root, "images", "3f", "2a", blockID)
	data, err := os.ReadFile(file)
	if err != nil || string(data) != "block" {
		t.Fatalf("block file: %q %v", data, err)
	}
	for path, want := range map[string]os.FileMode{
		filepath.Join(e.root, "images"):             0o700,
		filepath.Join(e.root, "images", "3f"):       0o700,
		filepath.Join(e.root, "images", "3f", "2a"): 0o700,
		file: 0o600,
	} {
		if got := mode(t, path); got != want {
			t.Errorf("%s: mode %o, want %o", path, got, want)
		}
	}
	if n, err := e.store.Size(context.Background(), "images", blockID); err != nil || n != 5 {
		t.Fatalf("size %d %v", n, err)
	}
	// O_EXCL: a block file is never written twice
	if err := e.write(t); err == nil {
		t.Fatal("second write of the same id succeeded")
	}
	if data, _ := os.ReadFile(file); string(data) != "block" {
		t.Fatal("existing block file changed")
	}
}

func TestStoreSizeReadsTheFlatLayout(t *testing.T) {
	e := newTestStore(t)
	ctx := context.Background()
	if _, err := e.store.Size(ctx, "images", blockID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing destination: %v", err)
	}
	dest := filepath.Join(e.root, "images")
	if err := os.Mkdir(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, blockID), []byte("flat"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := e.store.Size(ctx, "images", blockID); err != nil || n != 4 {
		t.Fatalf("flat block: %d %v", n, err)
	}
	// a fan-out folder of another block does not hide the flat file
	if err := os.MkdirAll(filepath.Join(dest, "3f", "2a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if n, err := e.store.Size(ctx, "images", blockID); err != nil || n != 4 {
		t.Fatalf("flat block beside fan-out folders: %d %v", n, err)
	}
	// the fan-out file wins
	if err := os.WriteFile(filepath.Join(dest, "3f", "2a", blockID), []byte("fanned"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := e.store.Size(ctx, "images", blockID); err != nil || n != 6 {
		t.Fatalf("fan-out block: %d %v", n, err)
	}
	// a link is refused, as image_file refuses it
	os.Remove(filepath.Join(dest, "3f", "2a", blockID))
	if err := os.Symlink(filepath.Join(dest, blockID), filepath.Join(dest, "3f", "2a", blockID)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Size(ctx, "images", blockID); !errors.Is(err, errOtherStore) {
		t.Fatalf("symlinked block: %v", err)
	}
	os.Remove(filepath.Join(dest, "3f", "2a", blockID))
	if err := os.Link(filepath.Join(dest, blockID), filepath.Join(e.root, "copy")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Size(ctx, "images", blockID); !errors.Is(err, errDamaged) {
		t.Fatalf("hard-linked block: %v", err)
	}
	os.Remove(filepath.Join(e.root, "copy"))
	os.Chmod(filepath.Join(dest, blockID), 0o640)
	if _, err := e.store.Size(ctx, "images", blockID); !errors.Is(err, errOtherStore) {
		t.Fatalf("readable block: %v", err)
	}
}

func TestStoreRules(t *testing.T) {
	cases := map[string]func(t *testing.T, e *testStoreEnv){
		"group bits on the root": func(t *testing.T, e *testStoreEnv) { os.Chmod(e.root, 0o750) },
		"other bits on the destination": func(t *testing.T, e *testStoreEnv) {
			os.Mkdir(filepath.Join(e.root, "images"), 0o700)
			os.Chmod(filepath.Join(e.root, "images"), 0o705)
		},
		"group bits on a fan-out folder": func(t *testing.T, e *testStoreEnv) {
			os.MkdirAll(filepath.Join(e.root, "images", "3f"), 0o700)
			os.Chmod(filepath.Join(e.root, "images", "3f"), 0o770)
		},
		"symlinked root": func(t *testing.T, e *testStoreEnv) {
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(e.root, link); err != nil {
				t.Fatal(err)
			}
			e.core.Root = link
		},
		"symlinked destination": func(t *testing.T, e *testStoreEnv) {
			other := t.TempDir()
			if err := os.Symlink(other, filepath.Join(e.root, "images")); err != nil {
				t.Fatal(err)
			}
		},
		"symlinked fan-out folder": func(t *testing.T, e *testStoreEnv) {
			os.Mkdir(filepath.Join(e.root, "images"), 0o700)
			if err := os.Symlink(t.TempDir(), filepath.Join(e.root, "images", "3f")); err != nil {
				t.Fatal(err)
			}
		},
		"wrong marker":     func(t *testing.T, e *testStoreEnv) { e.core.StoreID = "store-2" },
		"no store id":      func(t *testing.T, e *testStoreEnv) { e.core.StoreID = "" },
		"missing marker":   func(t *testing.T, e *testStoreEnv) { os.Remove(filepath.Join(e.root, marker)) },
		"wrong fsid":       func(t *testing.T, e *testStoreEnv) { e.core.StoreFS = "1" },
		"no recorded fsid": func(t *testing.T, e *testStoreEnv) { e.core.StoreFS = "" },
		"relative root":    func(t *testing.T, e *testStoreEnv) { e.core.Root = "rmmimages" },
		"missing root":     func(t *testing.T, e *testStoreEnv) { e.core.Root = filepath.Join(e.root, "gone") },
		"symlinked marker": func(t *testing.T, e *testStoreEnv) {
			other := filepath.Join(t.TempDir(), "m")
			os.WriteFile(other, []byte("store-1"), 0o600)
			os.Remove(filepath.Join(e.root, marker))
			os.Symlink(other, filepath.Join(e.root, marker))
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			e := newTestStore(t)
			change(t, e)
			if err := e.write(t); !errors.Is(err, errOtherStore) {
				t.Fatalf("write: %v", err)
			}
			if _, err := e.store.Size(context.Background(), "images", blockID); err == nil {
				t.Fatal("size: accepted")
			}
		})
	}
}

func TestStoreRefusesForeignOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	for _, path := range []string{"", "images"} {
		e := newTestStore(t)
		target := filepath.Join(e.root, path)
		if path != "" {
			os.Mkdir(target, 0o700)
		}
		if err := os.Chown(target, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if err := e.write(t); !errors.Is(err, errOtherStore) {
			t.Fatalf("%q owned by nobody: %v", path, err)
		}
	}
}

func TestStoreReserveAndNames(t *testing.T) {
	e := newTestStore(t)
	e.store.reserve = 1 << 62
	if err := e.write(t); !errors.Is(err, errNoSpace) {
		t.Fatalf("reserve: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(e.root, "images", "3f", "2a")); len(entries) != 0 {
		t.Fatal("a refused write left a file")
	}
	e.store.reserve = 0
	for _, dst := range []string{"", "..", "-x", "a/b", ".hidden"} {
		if _, err := e.store.Write(context.Background(), dst, blockID, []byte("x")); !errors.Is(err, errOtherStore) {
			t.Errorf("destination %q: %v", dst, err)
		}
	}
	if _, err := e.store.Write(context.Background(), "images", "../../x", []byte("x")); !errors.Is(err, errOtherStore) {
		t.Errorf("file name: %v", err)
	}
}

func TestStoreWriteRemove(t *testing.T) {
	e := newTestStore(t)
	w, err := e.store.Write(context.Background(), "images", blockID, []byte("block"))
	if err != nil {
		t.Fatal(err)
	}
	w.Remove()
	w.Remove()
	if _, err := os.Lstat(filepath.Join(e.root, "images", "3f", "2a", blockID)); !os.IsNotExist(err) {
		t.Fatalf("removed file: %v", err)
	}
}

func TestStoreReadsCoreSettingsOnceAMinute(t *testing.T) {
	e := newTestStore(t)
	for i := 0; i < 3; i++ {
		if _, err := e.store.settings(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if e.reads != 1 {
		t.Fatalf("%d reads", e.reads)
	}
	e.store.readAt = time.Now().Add(-coreMaxAge - time.Second)
	e.store.settings(context.Background())
	if e.reads != 2 {
		t.Fatalf("%d reads after a minute", e.reads)
	}
	// a failed read is no store
	e.store.read = func(context.Context) (coreRow, error) { return coreRow{}, errors.New("db down") }
	e.store.readAt = time.Time{}
	if err := e.write(t); !errors.Is(err, errOtherStore) {
		t.Fatalf("without core settings: %v", err)
	}
}

func TestStoreUsesTheSettingsRootWithoutCoreRoot(t *testing.T) {
	e := newTestStore(t)
	e.store.root, e.core.Root = e.root, ""
	if err := e.write(t); err != nil {
		t.Fatal(err)
	}
}
