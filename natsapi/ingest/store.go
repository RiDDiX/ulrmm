// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package ingest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// the rules of api/ulrmm/imaging/storage.py for a block write
const (
	marker     = ".ulrmm-images"
	dirFlags   = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	coreMaxAge = time.Minute
)

var (
	// the root or a folder is missing, foreign or not this server's store:
	// Django's directory() decides, the agent retries
	errOtherStore = errors.New("not this server's image store")
	errNoSpace    = errors.New("no space on the image store")
	// a stored file that is no private regular file: storage.DamagedFile
	errDamaged = errors.New("damaged block file")
)

// coreRow is what core_coresettings says about the store.
type coreRow struct {
	Root, StoreID, StoreFS string
}

// Store writes block files below the image store root.
type Store struct {
	root    string // ULRMM_IMAGING_ROOT, used when the core setting is empty
	reserve int64
	read    func(context.Context) (coreRow, error)

	mu      sync.Mutex
	core    coreRow
	readAt  time.Time
	flushMu sync.Mutex
	pending map[[2]uint64]*flushGroup
}

func NewStore(root string, reserve int64, read func(context.Context) (coreRow, error)) *Store {
	return &Store{root: root, reserve: reserve, read: read}
}

// settings re-reads the core row at most once a minute.
func (s *Store) settings(ctx context.Context) (coreRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.readAt.IsZero() && time.Since(s.readAt) < coreMaxAge {
		return s.core, nil
	}
	c, err := s.read(ctx)
	if err != nil {
		return coreRow{}, err
	}
	s.core, s.readAt = c, time.Now()
	return c, nil
}

// fsid is Python's str(os.statvfs(fd).f_fsid): glibc copies the two 32-bit
// halves of statfs' f_fsid into one unsigned long.
func fsid(fd int) (string, error) {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &st); err != nil {
		return "", err
	}
	v := uint64(uint32(st.Fsid.X__val[0])) | uint64(uint32(st.Fsid.X__val[1]))<<32
	return strconv.FormatUint(v, 10), nil
}

func private(fd int) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if int(st.Uid) != os.Geteuid() || st.Mode&0o077 != 0 {
		return errOtherStore
	}
	return nil
}

func readMarker(root int) (string, error) {
	fd, err := syscall.Openat(root, marker, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), marker)
	defer f.Close()
	buf := make([]byte, 64)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return "", err
	}
	return string(bytes.TrimSpace(buf[:n])), nil
}

// openRoot opens the store root and checks that it is this server's store:
// the marker holds the store id, the file system is the recorded one, and
// the folder is private to this user. Anything else is errOtherStore.
func (s *Store) openRoot(ctx context.Context) (int, error) {
	c, err := s.settings(ctx)
	if err != nil {
		return -1, errOtherStore
	}
	root := c.Root
	if root == "" {
		root = s.root
	}
	if !filepath.IsAbs(root) || c.StoreID == "" || c.StoreFS == "" {
		return -1, errOtherStore
	}
	fd, err := syscall.Open(root, dirFlags, 0)
	if err != nil {
		return -1, errOtherStore
	}
	ok := false
	defer func() {
		if !ok {
			syscall.Close(fd)
		}
	}()
	if m, err := readMarker(fd); err != nil || m != c.StoreID {
		return -1, errOtherStore
	}
	if fs, err := fsid(fd); err != nil || fs != c.StoreFS {
		return -1, errOtherStore
	}
	if err := private(fd); err != nil {
		return -1, errOtherStore
	}
	ok = true
	return fd, nil
}

// Check opens the store root with the checks of a write, on the core row
// read at most once a minute.
func (s *Store) Check(ctx context.Context) error {
	fd, err := s.openRoot(ctx)
	if err != nil {
		return err
	}
	return syscall.Close(fd)
}

// subdir opens a private folder below dir, made 0700 when create; a new
// folder is fsynced with its parent.
func subdir(dir int, name string, create bool, syncTime *time.Duration) (int, error) {
	if create {
		err := syscall.Mkdirat(dir, name, 0o700)
		if err == nil {
			start := time.Now()
			if err := syscall.Fsync(dir); err != nil {
				return -1, err
			}
			since(syncTime, start)
		} else if err != syscall.EEXIST {
			return -1, err
		}
	}
	fd, err := syscall.Openat(dir, name, dirFlags, 0)
	if err != nil {
		return -1, err
	}
	if err := private(fd); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// fanOut is the <aa>/<bb> folder of a block file: the first four hex digits
// of its uuid. Two characters never equal a block or image file name (a full
// uuid) or the marker, which lies in the root.
func fanOut(id string) (string, string) {
	return id[0:2], id[2:4]
}

// folders opens the destination folder and the fan-out folder of id; when
// reading, fan is -1 while the fan-out folder does not exist.
func (s *Store) folders(ctx context.Context, dst, id string, create bool, syncTime *time.Duration) (dest, fan int, err error) {
	if !destinRe.MatchString(dst) || !uuidRe.MatchString(id) {
		return -1, -1, errOtherStore
	}
	root, err := s.openRoot(ctx)
	if err != nil {
		return -1, -1, err
	}
	defer syscall.Close(root)
	dest, err = subdir(root, dst, create, syncTime)
	if err == syscall.ENOENT && !create {
		return -1, -1, os.ErrNotExist
	}
	if err != nil {
		return -1, -1, mapDirErr(err)
	}
	fan, err = fanDir(dest, id, create, syncTime)
	if err == syscall.ENOENT && !create {
		return dest, -1, nil
	}
	if err != nil {
		syscall.Close(dest)
		return -1, -1, mapDirErr(err)
	}
	return dest, fan, nil
}

func fanDir(dest int, id string, create bool, syncTime *time.Duration) (int, error) {
	aa, bb := fanOut(id)
	a, err := subdir(dest, aa, create, syncTime)
	if err != nil {
		return -1, err
	}
	defer syscall.Close(a)
	return subdir(a, bb, create, syncTime)
}

func mapDirErr(err error) error {
	if err == syscall.ENOSPC || err == syscall.EDQUOT {
		return errNoSpace
	}
	return errOtherStore
}

// Size is the length of a stored block file: the fan-out place first, then
// the flat one of a block stored before it. os.ErrNotExist when missing,
// errDamaged when it is no single-linked regular file (storage.DamagedFile).
func (s *Store) Size(ctx context.Context, dst, id string) (int64, error) {
	dest, fan, err := s.folders(ctx, dst, id, false, nil)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(dest)
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	fd, err := -1, error(syscall.ENOENT)
	if fan >= 0 {
		fd, err = syscall.Openat(fan, id, flags, 0)
		syscall.Close(fan)
	}
	if err == syscall.ENOENT {
		fd, err = syscall.Openat(dest, id, flags, 0)
	}
	if err == syscall.ENOENT {
		return 0, os.ErrNotExist
	}
	if err != nil {
		// a link (ELOOP) fails like in image_file: refused, nothing retired
		return 0, errOtherStore
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return 0, errDamaged
	}
	if int(st.Uid) != os.Geteuid() || st.Mode&0o077 != 0 {
		return 0, errOtherStore
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return 0, errDamaged
	}
	return st.Size, nil
}

// Written is a block file on disk until Remove or Keep.
type Written struct {
	writeTime, syncTime time.Duration
	dir                 int
	id                  string
}

// Remove unlinks the file again: its row was not inserted.
func (w *Written) Remove() {
	if w.dir >= 0 {
		syscall.Unlinkat(w.dir, w.id)
		syscall.Fsync(w.dir)
		w.Keep()
	}
}

// Keep closes the folder and leaves the file.
func (w *Written) Keep() {
	if w.dir >= 0 {
		syscall.Close(w.dir)
		w.dir = -1
	}
}

// A group retains the original file descriptors (including delayed write
// errors) until every data sync and the shared directory barrier succeed.
// Group by open directory identity so a changed mount cannot join a group.
type flushGroup struct {
	files    []*os.File
	done     chan struct{}
	err      error
	duration time.Duration
}

func (s *Store) flush(dir int, file *os.File) (time.Duration, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(dir, &st); err != nil {
		return 0, err
	}
	key := [2]uint64{uint64(st.Dev), uint64(st.Ino)}
	s.flushMu.Lock()
	if s.pending == nil {
		s.pending = make(map[[2]uint64]*flushGroup)
	}
	group := s.pending[key]
	leader := group == nil
	if leader {
		group = &flushGroup{done: make(chan struct{})}
		s.pending[key] = group
	}
	group.files = append(group.files, file)
	s.flushMu.Unlock()
	if leader {
		time.Sleep(2 * time.Millisecond)
		s.flushMu.Lock()
		delete(s.pending, key)
		s.flushMu.Unlock()
		start := time.Now()
		results := make(chan error, len(group.files))
		for _, f := range group.files {
			go func() { results <- f.Sync() }()
		}
		for range group.files {
			if err := <-results; err != nil {
				group.err = err
			}
		}
		if group.err == nil {
			group.err = syscall.Fsync(dir)
		}
		group.duration = time.Since(start)
		close(group.done)
	}
	<-group.done
	return group.duration / time.Duration(len(group.files)), group.err
}

// Write stores data as block file id of destination dst: created exclusively,
// 0600, fsynced with its folder.
func (s *Store) Write(ctx context.Context, dst, id string, data []byte) (*Written, error) {
	return s.write(ctx, dst, id, data, false)
}

func (s *Store) write(ctx context.Context, dst, id string, data []byte, batch bool) (*Written, error) {
	w := &Written{id: id}
	var fan int
	if batch {
		if !destinRe.MatchString(dst) || !uuidRe.MatchString(id) {
			return nil, errOtherStore
		}
		root, err := s.openRoot(ctx)
		if err != nil {
			return nil, err
		}
		fan, err = subdir(root, dst, true, &w.syncTime)
		syscall.Close(root)
		if err != nil {
			return nil, mapDirErr(err)
		}
	} else {
		dest, folder, err := s.folders(ctx, dst, id, true, &w.syncTime)
		if err != nil {
			return nil, err
		}
		syscall.Close(dest)
		fan = folder
	}
	w.dir = fan
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(fan, &st); err != nil {
		w.Keep()
		return nil, errOtherStore
	}
	// keep the reserve so a full volume does not take the server down with it
	if int64(st.Bavail)*int64(st.Frsize)-int64(len(data)) < s.reserve {
		w.Keep()
		return nil, errNoSpace
	}
	fd, err := syscall.Openat(fan, id, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		w.Keep()
		return nil, mapDirErr(err)
	}
	f := os.NewFile(uintptr(fd), id)
	err = func() error {
		defer f.Close()
		var info syscall.Stat_t
		if err := syscall.Fstat(fd, &info); err != nil {
			return err
		}
		if int(info.Uid) != os.Geteuid() || info.Mode&0o077 != 0 ||
			info.Mode&syscall.S_IFMT != syscall.S_IFREG || info.Nlink != 1 {
			return errOtherStore
		}
		start := time.Now()
		if _, err := f.Write(data); err != nil {
			return err
		}
		since(&w.writeTime, start)
		if batch {
			d, err := s.flush(fan, f)
			w.syncTime += d
			return err
		}
		start = time.Now()
		err := f.Sync()
		since(&w.syncTime, start)
		return err
	}()
	if err == nil && !batch {
		start := time.Now()
		err = syscall.Fsync(fan)
		since(&w.syncTime, start)
	}
	if err != nil {
		w.Remove()
		var pe *os.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		if err == syscall.ENOSPC || err == syscall.EDQUOT {
			return nil, errNoSpace
		}
		return nil, errOtherStore
	}
	return w, nil
}
