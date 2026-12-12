package vless

import (
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"hout-vless/internal/config"
)

var (
	ErrUnauthorized     = errors.New("vless: unknown uuid")
	ErrUserDisabled     = errors.New("vless: user disabled")
	ErrTrafficExhausted = errors.New("vless: traffic limit exceeded")
)

// UserState tracks credentials, limits, and live atomic metrics for one VLESS user.
type UserState struct {
	Name              string
	UUID              [16]byte
	UUIDString        string
	Enabled           atomic.Bool
	TrafficLimitBytes atomic.Int64 // 0 means unlimited

	BytesUp        atomic.Int64
	BytesDown      atomic.Int64
	ActiveConns    atomic.Int64
	TotalConns     atomic.Int64
	LastActiveUnix atomic.Int64
}

// CheckQuota verifies whether the user is still within their traffic quota.
func (u *UserState) CheckQuota() error {
	if !u.Enabled.Load() {
		return ErrUserDisabled
	}
	limit := u.TrafficLimitBytes.Load()
	if limit > 0 && (u.BytesUp.Load()+u.BytesDown.Load()) >= limit {
		return ErrTrafficExhausted
	}
	return nil
}

// UserStats is a JSON-friendly snapshot of a user's metrics.
type UserStats struct {
	Name           string  `json:"name"`
	UUID           string  `json:"uuid"`
	Enabled        bool    `json:"enabled"`
	TrafficLimitGB float64 `json:"traffic_limit_gb"`
	BytesUp        int64   `json:"bytes_up"`
	BytesDown      int64   `json:"bytes_down"`
	ActiveConns    int64   `json:"active_conns"`
	TotalConns     int64   `json:"total_conns"`
	LastActiveUnix int64   `json:"last_active_unix"`
}

// UserStore provides concurrent-safe UUID authentication and hot-reloading.
type UserStore struct {
	mu    sync.RWMutex
	users map[[16]byte]*UserState
}

// NewUserStore initializes a UserStore from configuration.
func NewUserStore(users []config.UserConfig) (*UserStore, error) {
	store := &UserStore{
		users: make(map[[16]byte]*UserState, len(users)),
	}
	if err := store.Reload(users); err != nil {
		return nil, err
	}
	return store, nil
}

// Reload updates the user map while preserving counters for existing UUIDs.
func (s *UserStore) Reload(cfgs []config.UserConfig) error {
	next := make(map[[16]byte]*UserState, len(cfgs))

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, c := range cfgs {
		raw, err := config.ParseUUID(c.UUID)
		if err != nil {
			return err
		}
		limitBytes := int64(c.TrafficLimitGB * 1024 * 1024 * 1024)
		if existing, ok := s.users[raw]; ok {
			existing.Name = c.Name
			existing.Enabled.Store(c.Enabled)
			existing.TrafficLimitBytes.Store(limitBytes)
			next[raw] = existing
		} else {
			u := &UserState{
				Name:       c.Name,
				UUID:       raw,
				UUIDString: config.FormatUUID(raw),
			}
			u.Enabled.Store(c.Enabled)
			u.TrafficLimitBytes.Store(limitBytes)
			next[raw] = u
		}
	}
	s.users = next
	return nil
}

// Authenticate validates a raw 16-byte UUID and checks enabled status & quota.
func (s *UserStore) Authenticate(uuid [16]byte) (*UserState, error) {
	s.mu.RLock()
	u, ok := s.users[uuid]
	s.mu.RUnlock()

	if !ok {
		return nil, ErrUnauthorized
	}
	if err := u.CheckQuota(); err != nil {
		return nil, err
	}
	u.LastActiveUnix.Store(time.Now().Unix())
	return u, nil
}

// Snapshot returns a sorted list of per-user traffic and connection stats.
func (s *UserStore) Snapshot() []UserStats {
	s.mu.RLock()
	out := make([]UserStats, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, UserStats{
			Name:           u.Name,
			UUID:           u.UUIDString,
			Enabled:        u.Enabled.Load(),
			TrafficLimitGB: float64(u.TrafficLimitBytes.Load()) / (1024 * 1024 * 1024),
			BytesUp:        u.BytesUp.Load(),
			BytesDown:      u.BytesDown.Load(),
			ActiveConns:    u.ActiveConns.Load(),
			TotalConns:     u.TotalConns.Load(),
			LastActiveUnix: u.LastActiveUnix.Load(),
		})
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].UUID < out[j].UUID
	})
	return out
}
