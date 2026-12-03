package web

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// DefaultAdminPassword is the web UI password until someone chooses their
// own. Signing in with it leads straight to choosing a new one, and the API
// refuses everything else until that is done.
const DefaultAdminPassword = "admin"

// PasswordFile is the file in the state directory holding the hash of a
// password chosen in the web UI.
const PasswordFile = "admin-password"

// MinPasswordLength is the shortest password the web UI accepts.
const MinPasswordLength = 8

// adminPassword is the web UI admin password. One chosen in the UI is kept in
// the state directory, never in the configuration file, which may be
// read-only or checked against a pinned hash. Precedence: the state file,
// then a configured hash (web.admin_password_hash or
// HYPERION_MME_ADMIN_PASSWORD_HASH), then the default password.
type adminPassword struct {
	mu        sync.Mutex
	path      string
	hash      string
	isDefault bool
}

func loadAdminPassword(stateDir, configured string) (*adminPassword, error) {
	p := &adminPassword{}
	if stateDir != "" {
		p.path = filepath.Join(stateDir, PasswordFile)
		b, err := os.ReadFile(p.path)
		switch {
		case err == nil && strings.TrimSpace(string(b)) != "":
			p.hash = strings.TrimSpace(string(b))
			return p, nil
		case err != nil && !errors.Is(err, os.ErrNotExist):
			return nil, err
		}
	}
	if configured != "" {
		p.hash = configured
		return p, nil
	}
	h, err := HashPassword(DefaultAdminPassword)
	if err != nil {
		return nil, err
	}
	p.hash, p.isDefault = h, true
	return p, nil
}

func (p *adminPassword) check(pw string) bool {
	p.mu.Lock()
	h := p.hash
	p.mu.Unlock()
	return CheckPassword(h, pw)
}

// usingDefault reports whether the default password is still in use.
func (p *adminPassword) usingDefault() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.isDefault
}

var (
	errPasswordShort   = errors.New("use at least 8 characters")
	errPasswordDefault = errors.New("choose a password other than the default")
)

// set validates, hashes and stores a new password.
func (p *adminPassword) set(user, pw string) error {
	if len(pw) < MinPasswordLength {
		return errPasswordShort
	}
	if pw == DefaultAdminPassword || strings.EqualFold(pw, user) {
		return errPasswordDefault
	}
	h, err := HashPassword(pw)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.path == "" {
		return errors.New("no state directory to store the password in")
	}
	if err := os.MkdirAll(filepath.Dir(p.path), 0o700); err != nil {
		return err
	}
	tmp := p.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(h+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p.path); err != nil {
		return err
	}
	p.hash, p.isDefault = h, false
	return nil
}
