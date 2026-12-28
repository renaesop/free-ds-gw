package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Protocol tests need two all-day endpoints independent of deployment order.
func fixtureConfig(t *testing.T) *config {
	t.Helper()
	c, err := loadConfig("config.json")
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]provider{}
	for _, p := range c.Providers {
		byName[p.Name] = p
	}
	c.Providers = []provider{byName["amd"], byName["sandbase"]}
	c.Providers[1].PreferLong = true
	c.Providers[1].FallbackOnly = false
	return c
}

func newTestRouter(t *testing.T, count int) *router {
	t.Helper()
	c := fixtureConfig(t)
	c.StickyWaitMS = 0
	c.QueueWaitMS = 0
	r, err := openRouter(c, c.Providers[:count], filepath.Join(t.TempDir(), "quota.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.db.Close() })
	return r
}

func TestTimeWindows(t *testing.T) {
	var ws windows
	if err := json.Unmarshal([]byte(`["23:00-02:00","12:00-13:00"]`), &ws); err != nil {
		t.Fatal(err)
	}
	for hour := 0; hour < 24; hour++ {
		tm := time.Date(2026, 12, 28, hour, 0, 0, 0, time.UTC)
		if ws.open(tm) != (hour == 23 || hour < 2 || hour == 12) {
			t.Error("boundary", hour)
		}
	}
	for _, s := range []string{`["00:00-00:00"]`, `["25:00-02:00"]`, `["10:30"]`} {
		if json.Unmarshal([]byte(s), &ws) == nil {
			t.Fatal("invalid window", s)
		}
	}
	r := newTestRouter(t, 1)
	now := time.Date(2026, 12, 28, 16, 0, 0, 0, time.UTC)
	ch := r.channels[0]
	ch.Windows = windows{{0, 60}}
	ch.StreamOnly = true
	ch.MaxBytes = 512
	ch.ExpiresAt = now.Add(time.Minute)
	for _, test := range []struct {
		q  *chat
		at time.Time
	}{
		{&chat{}, now}, {&chat{stream: true, size: 513}, now}, {&chat{stream: true}, now.Add(-time.Minute)},
		{&chat{stream: true}, ch.ExpiresAt},
	} {
		if _, _, _, err := r.choose(test.q, nil, test.at, test.at); !errors.Is(err, errBusy) {
			t.Fatal("unexpected eligible", test, err)
		}
	}
	if _, _, _, err := r.choose(&chat{stream: true, size: 512}, nil, now, now); err != nil {
		t.Fatal(err)
	}
}

func TestPersistentQuotaAndReset(t *testing.T) {
	r := newTestRouter(t, 2)
	ch := r.channels[1]
	ch.RPM = 1
	ch.Daily = 2
	r.channels = r.channels[1:]
	q := &chat{}
	now := time.Date(2026, 12, 28, 23, 58, 0, 0, time.UTC)
	sel, _, _, err := r.choose(q, nil, now, now)
	if err != nil {
		t.Fatal(err)
	}
	r.finish(sel, q, outcome{code: 200}, 1)
	if _, _, delay, err := r.choose(q, nil, now, now); !errors.Is(err, errBusy) || delay != time.Minute {
		t.Fatal("rpm", delay, err)
	}
	now = now.Add(time.Minute)
	sel, _, _, err = r.choose(q, nil, now, now)
	if err != nil {
		t.Fatal(err)
	}
	r.finish(sel, q, outcome{code: 200}, 1)
	path := r.db.Path()
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := openRouter(r.config, []provider{ch.provider}, path)
	if err != nil {
		t.Fatal(err)
	}
	defer next.db.Close()
	if next.channels[0].quota.Requests != 2 {
		t.Fatal("lost daily reservations")
	}
	if _, _, _, err = next.choose(q, nil, now, now); !errors.Is(err, errBusy) {
		t.Fatal("quota not enforced across restart")
	}
	now = now.Add(time.Minute) // SandBase resets at UTC midnight (08:00 in Shanghai)
	if _, _, _, err = next.choose(q, nil, now, now); err != nil || next.channels[0].quota.Requests != 1 {
		t.Fatal("reset", err)
	}
}

func TestDailyLimitUnderConcurrency(t *testing.T) {
	r := newTestRouter(t, 1)
	ch := r.channels[0]
	ch.Daily = 10
	ch.RPM = 100
	ch.Concurrency = 100
	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			q := &chat{}
			sel, _, err := r.acquire(t.Context(), q, nil)
			if err == nil {
				successes.Add(1)
				r.finish(sel, q, outcome{code: 200}, 1)
			} else if !errors.Is(err, errBusy) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 10 || ch.inflight != 0 || ch.quota.Requests != 10 {
		t.Fatal(successes.Load(), ch.inflight, ch.quota.Requests)
	}
}

func TestStickyWaitAndQueue(t *testing.T) {
	r := newTestRouter(t, 2)
	r.config.StickyWaitMS = 500
	r.config.QueueWaitMS = 3000
	now := time.Now()
	q := &chat{}
	r.bind(q.session, "amd", now)
	ch := r.channels[0]
	ch.inflight = ch.Concurrency
	if _, wait, _, _ := r.choose(q, nil, now, now); wait != 500*time.Millisecond {
		t.Fatal(wait)
	}
	if sel, _, _, err := r.choose(q, nil, now, now.Add(time.Second)); err != nil || sel.ch.Name != "sandbase" {
		t.Fatal(err)
	}
	r.channels[1].Tier = "paid"
	r.config.AllowPaid = true
	r.channels[1].inflight = 0
	if _, wait, _, _ := r.choose(q, nil, now, now.Add(time.Second)); wait <= 0 {
		t.Fatal("did not wait for free capacity before paying")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, _, err := r.acquire(ctx, q, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	ch.inflight = 0
	ch.quota.Cooldown = now.Add(time.Minute)
	if sel, _, _, err := r.choose(q, nil, now, now); err != nil || !sel.ch.paid() {
		t.Fatal("failed to route around cooldown")
	}
}

func TestAffinityKeyAndExpiry(t *testing.T) {
	first, err := parseChat([]byte(short), nil)
	if err != nil {
		t.Fatal(err)
	}
	later, err := parseChat([]byte(strings.TrimSuffix(short, "]}")+`,{"role":"assistant","content":"hello"},{"role":"user","content":"next"}]}`), nil)
	if err != nil || first.session != later.session {
		t.Fatal("unstable chat affinity", err)
	}
	r := newTestRouter(t, 2)
	now := time.Now()
	r.bind(first.session, "sandbase", now)
	now = now.Add(180 * time.Minute)
	if s, _, _, err := r.choose(later, nil, now, now); err != nil || s.sticky || s.ch.Name != "amd" {
		t.Fatal("expired binding used")
	}
}

func TestInvalidConfiguration(t *testing.T) {
	b, err := os.ReadFile("config.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{`"max_output_tokens": 4096`, `"max_output_tokens": 0`},
		{`"tier": "evaluation"`, `"tier": "free"`},
		{"-1214:free", "-1214"},
		{"deepseek-ai/DeepSeek-V4.1-Flash-1214", "deepseek-ai/DeepSeek-V4.1-Flash-1214:auto"},
		{"https://api.sandbase.ai", "http://api.sandbase.ai"},
		{`"name": "sandbase"`, `"name": "amd"`},
		{"Asia/Shanghai", "Invalid/Zone"},
		{"allow_paid", "allow_peid"},
	} {
		file := filepath.Join(t.TempDir(), "bad.json")
		if err = os.WriteFile(file, []byte(strings.Replace(string(b), pair[0], pair[1], 1)), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = loadConfig(file); err == nil {
			t.Fatal("bad config accepted", pair)
		}
	}
}

func TestRetryAfterDate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	headers := map[string]string{"retry-after": now.Add(time.Minute).Format(http.TimeFormat)}
	if retryDelay(headers, now) != time.Minute {
		t.Fatal("date not parsed")
	}
}

// Advance a logical clock over the reference three-hour workload. This checks
// local admission limits, not provider latency, pricing or an actual cache hit.
func TestNightlyAdmission(t *testing.T) {
	r, byName := livePolicy(t)
	start := time.Date(2026, 12, 28, 0, 0, 0, 0, r.config.zone)
	for i := range 600 {
		// 300 short, 150 medium, 50 long plus 20% headroom in that mix.
		size := 12000
		switch i % 10 {
		case 6, 7, 8:
			size = 72000
		case 9:
			size = 312000
		}
		q := &chat{size: size, session: [32]byte{byte(i), byte(i >> 8)}}
		now := start.Add(time.Duration(i) * 18 * time.Second)
		sel, _, _, err := r.choose(q, nil, now, now)
		if err != nil {
			t.Fatal("admission", i, err)
		}
		r.finishAt(sel, q, outcome{code: 200}, 1, now)
	}
	for name, ch := range byName {
		t.Log(name, ch.stats.Successes)
		if want := map[string]int{"amd": 360, "vultr": 240}[name]; ch.stats.Successes != want {
			t.Fatal("unexpected distribution", name, ch.stats.Successes)
		}
	}
}

func TestFreeAccessAndQuotaErrors(t *testing.T) {
	r := newTestRouter(t, 1)
	q := &chat{}
	sel, _, err := r.acquire(t.Context(), q, nil)
	if err != nil {
		t.Fatal(err)
	}
	res := upstreamError(429, nil, []byte(`{"error":{"code":"free_rate_limited","metadata":{"reason":"err_free_access_denied"}}}`))
	r.finish(sel, q, res, 1)
	if !res.retry || res.reason != "err_free_access_denied" || time.Until(sel.ch.quota.Cooldown) < 9*time.Minute {
		t.Fatal("account access treated as transient rate limit")
	}
	res = upstreamError(429, nil, []byte(`{"error":{"metadata":{"reason":"err_free_rate","retry_after_seconds":87}}}`))
	if res.retryAfter != 87*time.Second {
		t.Fatal("missing retry delay")
	}
	res = upstreamError(401, nil, []byte(`{"error":{"code":"private","metadata":{"reason":"private"}}}`))
	if res.reason != "" {
		t.Fatal("unsafe upstream diagnostic")
	}
}
