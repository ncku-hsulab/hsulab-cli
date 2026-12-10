package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"

	"github.com/ncku-hsulab/hsulab-cli/internal/config"
)

// ErrSessionEnded means the Portal no longer accepts the stored sign-in (revoked, expired,
// account disabled). The credentials have been removed.
var ErrSessionEnded = errors.New("the Portal ended this CLI sign-in")

// refreshMargin keeps a token from expiring between the check and the request.
const refreshMargin = 30 * time.Second

// Manager hands out access tokens for one Portal, refreshing them under a cross-process lock.
type Manager struct {
	Portal string
	Store  Store
	HTTP   *http.Client
	Now    func() time.Time

	lockPath string
}

// NewManager builds a manager for portal.
func NewManager(portal string, store Store, client *http.Client) (*Manager, error) {
	dir, err := config.Dir()
	if err != nil {
		return nil, err
	}
	return &Manager{
		Portal:   portal,
		Store:    store,
		HTTP:     client,
		Now:      time.Now,
		lockPath: filepath.Join(dir, "credentials.lock"),
	}, nil
}

// Credentials returns the stored credentials or ErrNoCredentials.
func (m *Manager) Credentials() (*Credentials, error) {
	creds, err := m.Store.Load(m.Portal)
	if err != nil {
		return nil, err
	}
	if creds.RefreshToken == "" {
		return nil, ErrNoCredentials
	}
	return creds, nil
}

// Save stores a fresh sign-in. A sign-in it replaces is revoked on the Portal (best effort), so
// re-verifying never leaves an orphaned entry under the account's signed-in devices.
func (m *Manager) Save(ctx context.Context, server ServerConfig, result *LoginResult, deviceName string) error {
	now := m.Now()
	creds := &Credentials{
		Portal:       m.Portal,
		Server:       server,
		RefreshToken: result.Token.RefreshToken,
		// The sign-in's own access token has no API audience; each API's token comes from
		// the first refresh for that resource.
		Access:     map[string]AccessToken{},
		Identity:   result.Identity,
		DeviceName: deviceName,
		SignedInAt: now,
		Scope:      result.Scope,
	}
	return m.withLock(func() error {
		previous, loadErr := m.Credentials()
		if err := m.Store.Save(creds); err != nil {
			return err
		}
		if loadErr == nil && previous.RefreshToken != creds.RefreshToken {
			_ = Revoke(ctx, m.HTTP, previous.Server, previous.RefreshToken)
		}
		return nil
	})
}

// SetIdentity records who the credentials belong to, as reported by the Portal.
func (m *Manager) SetIdentity(identity Identity) error {
	return m.withLock(func() error {
		creds, err := m.Credentials()
		if err != nil {
			return err
		}
		creds.Identity = identity
		return m.Store.Save(creds)
	})
}

type noRefreshKey struct{}

// WithoutRefresh restricts token use to the existing cache, so read-only probes never rotate credentials.
func WithoutRefresh(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRefreshKey{}, true)
}

// Token returns a valid access token for resource. rejected names a token the server just
// refused (pass "" normally); it is never handed out again.
func (m *Manager) Token(ctx context.Context, resource, rejected string) (string, error) {
	usable := func(creds *Credentials) (string, bool) {
		cached, ok := creds.Access[resource]
		if !ok || cached.Token == rejected || !cached.Valid(m.Now(), refreshMargin) {
			return "", false
		}
		return cached.Token, true
	}
	creds, err := m.Credentials()
	if err != nil {
		return "", err
	}
	if token, ok := usable(creds); ok {
		return token, nil
	}
	if ctx.Value(noRefreshKey{}) != nil {
		return "", ErrNoCredentials
	}
	var token string
	err = m.withLock(func() error {
		// Another process may have refreshed while this one waited for the lock.
		creds, err := m.Credentials()
		if err != nil {
			return err
		}
		if cached, ok := usable(creds); ok {
			token = cached
			return nil
		}
		response, err := Refresh(ctx, m.HTTP, creds.Server, creds.RefreshToken, resource)
		if IsInvalidGrant(err) {
			_ = m.Store.Delete(m.Portal)
			return ErrSessionEnded
		}
		if err != nil {
			return fmt.Errorf("refresh access token: %w", err)
		}
		if response.RefreshToken != "" {
			creds.RefreshToken = response.RefreshToken
		}
		if creds.Access == nil {
			creds.Access = map[string]AccessToken{}
		}
		creds.Access[resource] = accessFrom(response, m.Now())
		if err := m.Store.Save(creds); err != nil {
			return fmt.Errorf("store rotated refresh token: %w", err)
		}
		token = response.AccessToken
		return nil
	})
	return token, err
}

// Logout revokes the sign-in on the Portal (best effort) and deletes local credentials.
// It reports whether the server confirmed the revocation.
func (m *Manager) Logout(ctx context.Context) (bool, error) {
	var revoked bool
	err := m.withLock(func() error {
		creds, err := m.Credentials()
		if errors.Is(err, ErrNoCredentials) {
			return ErrNoCredentials
		}
		if err != nil {
			return err
		}
		revoked = Revoke(ctx, m.HTTP, creds.Server, creds.RefreshToken) == nil
		return m.Store.Delete(m.Portal)
	})
	return revoked, err
}

func (m *Manager) withLock(fn func() error) error {
	if err := config.WriteFileAtomicIfMissing(m.lockPath); err != nil {
		return err
	}
	lock := flock.New(m.lockPath)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	locked, err := lock.TryLockContext(ctx, 50*time.Millisecond)
	if err != nil {
		return fmt.Errorf("lock credentials: %w", err)
	}
	if !locked {
		return errors.New("timed out waiting for another hsulab process to refresh credentials")
	}
	defer func() { _ = lock.Unlock() }()
	return fn()
}
