package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

type quota struct {
	Points   *dailyPoints `json:",omitempty"`
	Day      string
	Requests int
	Recent   []time.Time
	Cooldown time.Time
	Failures int
}

func (q *quota) refresh(now time.Time, zone *time.Location) {
	if q.Points != nil && !now.Before(q.Points.Reset) {
		q.Points = nil
	}
	day := now.In(zone).Format(time.DateOnly)
	if q.Day != day {
		q.Day = day
		q.Requests = 0
	}
	for len(q.Recent) > 0 && !q.Recent[0].After(now.Add(-time.Minute)) {
		q.Recent = q.Recent[1:]
	}
}

type counters struct {
	Attempts   int   `json:"attempts"`
	Successes  int   `json:"successes"`
	Sticky     int   `json:"sticky_successes"`
	Failovers  int   `json:"failover_successes"`
	Switches   int   `json:"session_switches"`
	RateLimits int   `json:"upstream_429"`
	Errors     int   `json:"errors"`
	Prompt     int64 `json:"prompt_tokens"`
	Output     int64 `json:"completion_tokens"`
	Reported   int64 `json:"prompt_tokens_with_cache_info"`
	Cached     int64 `json:"cached_tokens"`
	WarmPrompt int64 `json:"sticky_prompt_tokens_with_cache_info"`
	WarmCached int64 `json:"sticky_cached_tokens"`
}

type channel struct {
	provider
	quota    quota
	inflight int
	stats    counters
}

type binding struct {
	name  string
	until time.Time
}

type router struct {
	config   *config
	db       *bolt.DB
	mu       sync.Mutex
	channels []*channel
	sticky   map[[32]byte]binding
	changed  chan struct{}
}

var quotaBucket = []byte("quota-v1")

func openRouter(c *config, active []provider, file string) (*router, error) {
	db, err := bolt.Open(file, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	r := &router{config: c, db: db, sticky: make(map[[32]byte]binding), changed: make(chan struct{})}
	err = db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(quotaBucket)
		if err != nil {
			return err
		}
		for _, p := range active {
			ch := &channel{provider: p}
			if data := b.Get([]byte(p.Name)); data != nil {
				if err := json.Unmarshal(data, &ch.quota); err != nil {
					return fmt.Errorf("read quota %s: %w", p.Name, err)
				}
			}
			r.channels = append(r.channels, ch)
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return r, nil
}

func (r *router) save(ch *channel) error {
	data, err := json.Marshal(ch.quota)
	if err != nil {
		return err
	}
	return r.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(quotaBucket).Put([]byte(ch.Name), data)
	})
}

type selection struct {
	ch       *channel
	sticky   bool
	switched bool
}

var (
	errClosed  = errors.New("outside gateway hours")
	errBusy    = errors.New("no available provider")
	errStorage = errors.New("quota not recorded")
)

// Capacity and quota are reserved under the same lock. Never hold it during
// network I/O. Each provider can be tried at most once per incoming request.
func (r *router) acquire(ctx context.Context, req *chat, tried map[string]bool) (selection, time.Duration, error) {
	start := time.Now()
	for {
		if err := ctx.Err(); err != nil {
			return selection{}, 0, err
		}
		r.mu.Lock()
		sel, wait, retry, err := r.choose(req, tried, start, time.Now())
		changed := r.changed
		r.mu.Unlock()
		if wait <= 0 {
			return sel, retry, err
		}
		select {
		case <-ctx.Done():
			return selection{}, 0, ctx.Err()
		case <-changed:
		case <-time.After(wait):
		}
	}
}

// choose is called with r.mu held. Free capacity always outranks paid affinity.
func (r *router) choose(req *chat, tried map[string]bool, start, now time.Time) (selection, time.Duration, time.Duration, error) {
	c := r.config
	local := now.In(c.zone)
	if !c.Windows.open(local) {
		return selection{}, 0, 0, errClosed
	}
	b := r.sticky[req.session]
	var best *channel
	score := math.MaxInt
	var retry time.Duration
	stickyWait := start.Add(time.Duration(c.StickyWaitMS) * time.Millisecond).Sub(now)
	queueWait := start.Add(time.Duration(c.QueueWaitMS) * time.Millisecond).Sub(now)
	var waitForPin, waitForFree time.Duration
	for _, ch := range r.channels {
		p := ch.provider
		if tried[p.Name] || !p.open(local) || p.StreamOnly && !req.stream ||
			p.MaxBytes > 0 && req.size > p.MaxBytes || p.paid() && (!c.AllowPaid || req.freeOnly) ||
			p.MaxOutput > 0 && req.output > p.MaxOutput {
			continue
		}
		q := &ch.quota
		q.refresh(now, p.resetZone)
		sticky := b.name == p.Name && now.Before(b.until)
		var delay time.Duration
		daily := p.Daily > 0 && q.Requests >= p.Daily
		if daily {
			d := now.In(p.resetZone)
			delay = time.Date(d.Year(), d.Month(), d.Day()+1, 0, 0, 0, 0, p.resetZone).Sub(now)
		}
		if q.Points != nil && q.Points.Remaining <= 0 {
			daily = true
			delay = max(delay, q.Points.Reset.Sub(now))
		}
		delay = max(delay, q.Cooldown.Sub(now))
		if len(q.Recent) >= p.RPM {
			delay = max(delay, q.Recent[len(q.Recent)-p.RPM].Add(time.Minute).Sub(now))
		}
		// After a failure admit one probe at a time until a successful response.
		if delay > 0 || ch.inflight >= p.Concurrency || q.Failures > 0 && ch.inflight > 0 {
			// A release wakes waiters immediately. Recheck at most once per
			// second if the only impediment is in-flight capacity.
			busyOnly := delay == 0
			if busyOnly {
				delay = time.Second
			}
			if retry == 0 || delay < retry {
				retry = delay
			}
			if !p.paid() && !daily && !now.Before(q.Cooldown) {
				if sticky && stickyWait > 0 && (busyOnly || delay <= stickyWait) {
					waitForPin = min(stickyWait, delay)
				}
				if !p.FallbackOnly && queueWait > 0 && (busyOnly || delay <= queueWait) {
					if waitForFree == 0 || delay < waitForFree {
						waitForFree = min(queueWait, delay)
					}
				}
			}
			continue
		}
		rank := ch.priority(req, c.LongBytes, sticky)
		if rank < score {
			best, score = ch, rank
		}
	}
	if waitForPin > 0 {
		return selection{}, waitForPin, 0, nil
	}
	if waitForFree > 0 && (best == nil || best.paid() || score == lastResort) {
		return selection{}, waitForFree, 0, nil
	}
	if best == nil {
		return selection{}, 0, retry, errBusy
	}
	best.quota.Requests++
	best.quota.Recent = append(best.quota.Recent, now)
	if err := r.save(best); err != nil {
		slog.Error("could not persist reservation", "error", err)
		return selection{}, 0, 0, errStorage
	}
	best.inflight++
	best.stats.Attempts++
	bound := b.name != "" && now.Before(b.until)
	return selection{
		ch: best, sticky: bound && best.Name == b.name,
		switched: bound && best.Name != b.name,
	}, 0, 0, nil
}

func (r *router) finish(sel selection, req *chat, res outcome, attempt int) {
	r.finishAt(sel, req, res, attempt, time.Now())
}

func (r *router) finishAt(sel selection, req *chat, res outcome, attempt int, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ch := sel.ch
	ch.inflight--
	close(r.changed)
	r.changed = make(chan struct{})
	q, s := &ch.quota, &ch.stats
	pointsChanged := q.updatePoints(res.points, now)
	if res.code == 200 {
		s.Successes++
		if sel.sticky {
			s.Sticky++
		}
		if attempt > 1 {
			s.Failovers++
		}
		if sel.switched {
			s.Switches++
		}
		r.bind(req.session, ch.Name, now)
		if u := res.usage; u != nil {
			s.Prompt += u.Prompt
			s.Output += u.Output
			if hit := u.cache(); hit != nil && *hit >= 0 && *hit <= u.Prompt {
				s.Reported += u.Prompt
				s.Cached += *hit
				if sel.sticky {
					s.WarmPrompt += u.Prompt
					s.WarmCached += *hit
				}
			}
		}
		// An older request completing must not undo a newer 429.
		if q.Failures > 0 && !q.Cooldown.After(now) {
			q.Failures = 0
		} else if !pointsChanged {
			return
		}
	} else {
		s.Errors++
		if !res.retry || res.code == 400 || res.code == 413 {
			return
		}
		q.Failures++
		backoff := time.Second << min(q.Failures-1, 6)
		if res.code >= 500 && ch.BackoffSeconds > 0 {
			backoff = min(5*time.Minute, time.Duration(ch.BackoffSeconds)*backoff)
		}
		switch res.code {
		case 429:
			s.RateLimits++
			backoff = max(backoff, 5*time.Second)
			if res.reason == "err_free_access_denied" {
				backoff = 10 * time.Minute
			}
			if res.reason == "daily_usage_exceeded" && res.retryAfter <= 0 {
				backoff = 15 * time.Minute
			}
		case 401, 402, 403, 404:
			backoff = 10 * time.Minute
		}
		until := now.Add(max(backoff, res.retryAfter))
		if q.Cooldown.Before(until) {
			q.Cooldown = until
		}
	}
	if err := r.save(ch); err != nil {
		slog.Error("could not persist cooldown", "error", err)
	}
}

func (r *router) bind(key [32]byte, name string, now time.Time) {
	if len(r.sticky) >= 10000 {
		var oldest [32]byte
		var expiry time.Time
		for k, v := range r.sticky {
			if !now.Before(v.until) {
				delete(r.sticky, k)
				continue
			}
			if expiry.IsZero() || v.until.Before(expiry) {
				oldest, expiry = k, v.until
			}
		}
		if len(r.sticky) >= 10000 {
			delete(r.sticky, oldest)
		}
	}
	r.sticky[key] = binding{name, now.Add(time.Duration(r.config.StickyMinutes) * time.Minute)}
}

func (r *router) status(now time.Time) any {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := now.In(r.config.zone)
	providers := make([]any, 0, len(r.channels))
	for _, ch := range r.channels {
		q := ch.quota
		q.refresh(now, ch.resetZone)
		var ratio *float64
		if ch.stats.Reported > 0 {
			v := float64(ch.stats.Cached) / float64(ch.stats.Reported)
			ratio = &v
		}
		var warm *float64
		if ch.stats.WarmPrompt > 0 {
			v := float64(ch.stats.WarmCached) / float64(ch.stats.WarmPrompt)
			warm = &v
		}
		var remaining *int
		if ch.Daily > 0 {
			v := max(0, ch.Daily-q.Requests)
			remaining = &v
		}
		providers = append(providers, map[string]any{
			"name": ch.Name, "model": ch.Model, "tier": ch.Tier, "in_window": ch.open(t),
			"inflight": ch.inflight, "requests_today": q.Requests, "daily_limit": ch.Daily,
			"requests_last_minute": len(q.Recent), "rpm_limit": ch.RPM,
			"daily_remaining": remaining, "daily_reserve": ch.DailyReserve,
			"daily_points": q.Points, "sticky_cache_hit_ratio": warm,
			"concurrency_limit": ch.Concurrency, "consecutive_failures": q.Failures,
			"fallback_only":    ch.FallbackOnly,
			"cooldown_seconds": max(0, math.Ceil(q.Cooldown.Sub(now).Seconds())),
			"since_start":      ch.stats, "cache_hit_ratio": ratio,
		})
	}
	return map[string]any{"time": t, "in_window": r.config.Windows.open(t), "allow_paid": r.config.AllowPaid, "providers": providers}
}
