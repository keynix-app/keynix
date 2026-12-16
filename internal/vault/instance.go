package vault

import (
	"errors"
	"os"
	"path/filepath"
)

// ErrAlreadyRunning means another Keynix window already has this vault open.
var ErrAlreadyRunning = errors.New("another Keynix instance is already running")

// InstanceLock keeps other Keynix windows from opening the same vault. Two windows
// would each hold their own in-memory copy and overwrite each other's changes on save.
// The OS releases the lock when the process exits, even after a crash.
type InstanceLock struct{ f *os.File }

// AcquireInstanceLock takes the lock for this store's folder, or returns
// ErrAlreadyRunning when another process holds it.
func (s *Store) AcquireInstanceLock() (*InstanceLock, error) {
	f, err := os.OpenFile(filepath.Join(s.baseDir, "keynix.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return &InstanceLock{f: f}, nil
}

// Release gives the lock up.
func (l *InstanceLock) Release() {
	if l != nil && l.f != nil {
		_ = unlockFile(l.f)
		_ = l.f.Close()
		l.f = nil
	}
}
