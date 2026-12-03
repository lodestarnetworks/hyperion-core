// SPDX-License-Identifier: Apache-2.0
// Adapted from VectorCore MME internal/gtpv2/s11/recovery_counter.go for cold ownership transfer.
package mme

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// advanceServingRecoveryCounter durably increments the one-octet GTPv2-C
// restart counter. A stable lock file fences concurrent MME owners while the
// state file is atomically replaced and its parent directory is fsynced.
func advanceServingRecoveryCounter(path string) (uint8, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) == "." {
		return 0, errors.New("s11: recovery counter requires a clean absolute file path")
	}
	directory := filepath.Dir(path)
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return 0, fmt.Errorf("s11: open recovery counter lock: %w", err)
	}
	defer lock.Close()
	if err := validateCounterFile(lock, true); err != nil {
		return 0, fmt.Errorf("s11: recovery counter lock: %w", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return 0, fmt.Errorf("s11: lock recovery counter: %w", err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) //nolint:errcheck

	var current uint8
	state, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err == nil {
		if err := validateCounterFile(state, false); err != nil {
			_ = state.Close()
			return 0, fmt.Errorf("s11: recovery counter state: %w", err)
		}
		contents, readErr := io.ReadAll(io.LimitReader(state, 16))
		closeErr := state.Close()
		if readErr != nil || closeErr != nil {
			return 0, fmt.Errorf("s11: read recovery counter: %w", errors.Join(readErr, closeErr))
		}
		if len(contents) >= 16 {
			return 0, errors.New("s11: recovery counter record is too long")
		}
		parsed, parseErr := strconv.ParseUint(strings.TrimSpace(string(contents)), 10, 8)
		if parseErr != nil {
			return 0, fmt.Errorf("s11: parse recovery counter: %w", parseErr)
		}
		current = uint8(parsed)
	} else {
		return 0, fmt.Errorf("s11: open recovery counter state: %w", err)
	}

	next := current + 1
	temporary, err := os.CreateTemp(directory, ".s11-recovery-counter.*")
	if err != nil {
		return 0, fmt.Errorf("s11: create recovery counter replacement: %w", err)
	}
	temporaryPath := temporary.Name()
	removeTemporary := true
	defer func() {
		_ = temporary.Close()
		if removeTemporary {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return 0, fmt.Errorf("s11: secure recovery counter replacement: %w", err)
	}
	if _, err := fmt.Fprintf(temporary, "%d\n", next); err != nil {
		return 0, fmt.Errorf("s11: write recovery counter replacement: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return 0, fmt.Errorf("s11: sync recovery counter replacement: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return 0, fmt.Errorf("s11: close recovery counter replacement: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return 0, fmt.Errorf("s11: install recovery counter replacement: %w", err)
	}
	removeTemporary = false
	parent, err := os.Open(directory)
	if err != nil {
		return 0, fmt.Errorf("s11: open recovery counter directory: %w", err)
	}
	syncErr := parent.Sync()
	closeErr := parent.Close()
	if syncErr != nil || closeErr != nil {
		return 0, fmt.Errorf("s11: sync recovery counter directory: %w", errors.Join(syncErr, closeErr))
	}
	return next, nil
}

func validateCounterFile(file *os.File, writable bool) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("must be a regular owner-only file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 {
		return errors.New("must have exactly one hard link")
	}
	if writable && info.Mode().Perm()&0o200 == 0 {
		return errors.New("must be owner-writable")
	}
	return nil
}
