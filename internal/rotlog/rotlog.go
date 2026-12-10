// Package rotlog is the one log file every long-running hsulab process writes where the platform has no bounded
// log sink of its own (launchd and the Windows service manager discard or leave unbounded output). The file is
// capped: when the active file would grow past MaxBytes it is rotated to name.1, older backups move up, and the
// oldest beyond Keep is deleted. A hot loop therefore rewrites the same few megabytes instead of filling the disk.
//
// The total on disk is at most (Keep+1) × MaxBytes plus one record: 2 MiB × 4 files = 8 MiB by default. That is
// about a week of ordinary daemon or agent output and a bounded loss for a runaway one.
package rotlog

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"sync"
)

// Defaults for every hsulab process log.
const (
	DefaultMaxBytes int64 = 2 << 20
	DefaultKeep           = 3
)

// Options configure a Writer. Zero values take the defaults; Mode defaults to 0600.
type Options struct {
	MaxBytes int64
	Keep     int
	Mode     fs.FileMode
}

// Writer appends to one capped log file. It is safe for concurrent use.
type Writer struct {
	path string
	opts Options

	mu   sync.Mutex
	file *os.File
	size int64
}

// Open opens path for appending. A file that is already larger than MaxBytes (a log written before the cap existed)
// is rotated at once, so the cap holds from the first write. A symbolic link at path is refused: the log is never
// written through a link that another user could have planted.
func Open(path string, opts Options) (*Writer, error) {
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = DefaultMaxBytes
	}
	if opts.Keep <= 0 {
		opts.Keep = DefaultKeep
	}
	if opts.Mode == 0 {
		opts.Mode = 0o600
	}
	w := &Writer{path: path, opts: opts}
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	case info.Mode()&fs.ModeSymlink != 0:
		return nil, fmt.Errorf("refusing to write log %s: it is a symbolic link", path)
	case info.Size() > opts.MaxBytes:
		// rotate opens the fresh active file itself.
		if err := w.rotate(); err != nil {
			return nil, err
		}
		return w, nil
	}
	if err := w.openActive(); err != nil {
		return nil, err
	}
	return w, nil
}

// Write appends p, rotating first when the record would not fit. A single record larger than MaxBytes is written
// whole into a fresh file rather than split.
func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return 0, fs.ErrClosed
	}
	if w.size > 0 && w.size+int64(len(p)) > w.opts.MaxBytes {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

// Close closes the active file. Writes after Close fail with fs.ErrClosed.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

// Path is the active log file.
func (w *Writer) Path() string { return w.path }

// rotate moves path to path.1 (and the backups up one), then opens a new active file. The active file is closed
// first so Windows can rename it.
func (w *Writer) rotate() error {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	_ = os.Remove(w.backup(w.opts.Keep))
	for i := w.opts.Keep - 1; i >= 1; i-- {
		if err := os.Rename(w.backup(i), w.backup(i+1)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(w.path, w.backup(1)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	w.size = 0
	return w.openActive()
}

func (w *Writer) openActive() error {
	file, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, w.opts.Mode)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return err
	}
	w.file = file
	w.size = info.Size()
	return nil
}

func (w *Writer) backup(i int) string { return w.path + "." + strconv.Itoa(i) }
