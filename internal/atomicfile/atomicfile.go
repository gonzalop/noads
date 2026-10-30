// Package atomicfile replaces files so that no reader sees a half-written
// one, even after a crash.
package atomicfile

import (
	"io"
	"os"
	"path/filepath"
)

// Write replaces path with what w writes, through a temp file next to it
// that is flushed to disk, given mode perm and renamed into place.
func Write(path string, w io.WriterTo, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := w.WriteTo(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	SyncDir(filepath.Dir(path))
	return nil
}

// SyncDir flushes a directory so a rename or removal in it survives a
// power loss. It is best effort: some filesystems cannot sync directories.
func SyncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}
