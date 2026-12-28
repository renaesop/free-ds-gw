package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func livePolicy(t *testing.T) (*router, map[string]*channel) {
	t.Helper()
	c, err := loadConfig("config.live.json")
	if err != nil {
		t.Fatal(err)
	}
	if c.AllowPaid {
		t.Fatal("live policy enables paid")
	}
	c.QueueWaitMS, c.StickyWaitMS = 0, 0
	r, err := openRouter(c, c.Providers, filepath.Join(t.TempDir(), "quota.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.db.Close() })
	names := map[string]*channel{}
	for _, ch := range r.channels {
		names[ch.Name] = ch
	}
	return r, names
}

func TestShippedDefaults(t *testing.T) {
	a, err := os.ReadFile("config.json")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("config.live.json")
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("default and live config differ")
	}
}

func TestSessionRouting(t *testing.T) {
	r, ch := livePolicy(t)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	for i, tc := range []struct {
		size, prefix int
		stream       bool
		want         string
	}{
		{100, 0, false, "amd"}, {100, 0, true, "openference"},
		{12000, 4096, false, "orca"}, {12001, 4096, false, "amd"}, {12000, 4095, false, "amd"},
		{12000, 5100, true, "openference"}, {47999, 0, false, "amd"},
		{48000, 0, false, "vultr"}, {48000, 0, true, "openference"},
	} {
		q := &chat{size: tc.size, prefixBytes: tc.prefix, stream: tc.stream, session: [32]byte{byte(i)}}
		s, _, _, err := r.choose(q, nil, now, now)
		if err != nil || s.ch.Name != tc.want {
			t.Fatalf("case %d: got %+v err %v", i, s, err)
		}
		r.finishAt(s, q, outcome{code: 200}, 1, now)
	}
	p := ch["orca"]
	q := &chat{size: 8000, prefixBytes: 6000, session: [32]byte{101}}
	p.quota.Requests = 29
	s, _, _, err := r.choose(q, nil, now, now)
	if err != nil || s.ch != p {
		t.Fatal("missed last promotion")
	}
	r.finishAt(s, q, outcome{code: 200}, 1, now)
	next := *q
	next.session[0]++
	s, _, _, err = r.choose(&next, nil, now, now)
	if err != nil || s.ch.Name != "amd" {
		t.Fatal("did not preserve reserve")
	}
	r.finishAt(s, &next, outcome{code: 200}, 1, now)
	s, _, _, err = r.choose(q, nil, now, now)
	if err != nil || s.ch != p || !s.sticky {
		t.Fatal("pinned orca blocked by reserve")
	}
	hot := int64(900)
	r.finishAt(s, q, outcome{code: 200, usage: &usage{Prompt: 1000, Hit: &hot}}, 1, now)
	if p.stats.WarmPrompt != 1000 || p.stats.WarmCached != 900 {
		t.Fatal(p.stats)
	}
	q.session[0] += 2
	tried := map[string]bool{"amd": true, "vultr": true}
	s, _, _, err = r.choose(q, tried, now, now)
	if err != nil || s.ch != p {
		t.Fatal("reserve unavailable for fallback")
	}
	r.finishAt(s, q, outcome{code: 200}, 2, now)
	p.quota.Requests = 50
	s, _, _, err = r.choose(q, tried, now, now)
	if err != nil || s.ch.Name != "sandbase" || !s.switched {
		t.Fatal("daily cap ignored")
	}
	r.finishAt(s, q, outcome{code: 200}, 3, now)
	tried["sandbase"] = true
	if _, _, _, err = r.choose(q, tried, now, now); err == nil {
		t.Fatal("routed to a disabled or paid channel")
	}
}

func TestPrefixDetection(t *testing.T) {
	prefix := strings.Repeat("a", 4200)
	for _, tc := range []struct {
		body string
		want bool
	}{
		{strings.Replace(short, "hello", prefix, 1), false},
		{strings.Replace(short, `"user","content":"hello"`, `"system","content":"`+prefix+`"`, 1), true},
		{strings.TrimSuffix(short, "}") + `,"tools":[{"type":"function","function":{"description":"` + prefix + `"}}]}`, true},
		{strings.TrimSuffix(short, "]}") + `,{"role":"developer","content":"` + prefix + `"}]}`, false},
	} {
		q, err := parseChat([]byte(tc.body), nil)
		if err != nil || (q.prefixBytes >= 4096) != tc.want {
			t.Fatal(tc.want, err)
		}
	}
}

func TestBurstAndSticky(t *testing.T) {
	r, ch := livePolicy(t)
	now := time.Now()
	for i := 0; i < 49; i++ {
		q := &chat{session: [32]byte{byte(i)}}
		sel, _, _, err := r.choose(q, nil, now, now)
		if err != nil {
			t.Fatal(err)
		}
		r.finish(sel, q, outcome{code: 200}, 1)
	}
	if ch["amd"].stats.Successes != 48 || ch["vultr"].stats.Successes != 1 {
		t.Fatal("burst distribution")
	}
	now = now.Add(time.Minute)
	q := &chat{session: [32]byte{48}}
	sel, _, _, err := r.choose(q, nil, now, now)
	if err != nil || sel.ch.Name != "vultr" || !sel.sticky {
		t.Fatal("pin did not survive RPM recovery")
	}
	r.finish(sel, q, outcome{code: 200}, 1)
	t.Log("49 simulated requests in one minute: AMD 48, Vultr 1; next turn stayed on Vultr")
}

func TestBudgetAndResets(t *testing.T) {
	r, ch := livePolicy(t)
	now := time.Now().Truncate(time.Second)
	reset := now.Add(time.Hour)
	h := map[string]string{"X-RateLimit-Limit-User-Daily-USD": "5", "x-ratelimit-remaining-user-daily-usd": "0.3", "X-RateLimit-Reset-User-Daily-USD": strconv.FormatInt(reset.Unix(), 10)}
	pts := readPoints(h, now)
	if pts == nil || !pts.Reset.Equal(reset) || pts.Remaining != 0.3 {
		t.Fatal(pts)
	}
	amd := ch["amd"]
	if !amd.quota.updatePoints(pts, now) {
		t.Fatal("missing points")
	}
	for i, expect := range []string{"vultr", "amd", "vultr", "amd"} {
		q := &chat{session: [32]byte{byte(i)}}
		if i == 1 || i == 2 {
			r.bind(q.session, "amd", now)
		}
		if i == 2 {
			h["x-ratelimit-remaining-user-daily-usd"] = "0"
			amd.quota.updatePoints(readPoints(h, now), now)
			if amd.quota.updatePoints(pts, now) {
				t.Fatal("stale response restored balance")
			}
		}
		if i == 3 {
			now = reset
		}
		sel, _, _, err := r.choose(q, nil, now, now)
		if err != nil || sel.ch.Name != expect {
			t.Fatal(i, err, sel.ch)
		}
		r.finish(sel, q, outcome{code: 200}, 1)
	}
	if readPoints(h, now) != nil || readPoints(nil, now) != nil {
		t.Fatal("expired or missing points")
	}
	for _, stamp := range []string{fmt.Sprint(reset.Unix()), fmt.Sprint(reset.UnixMilli()), fmt.Sprintf("%q", reset.Format(time.RFC3339))} {
		e := upstreamError(429, nil, []byte(`{"error":{"code":"daily_usage_exceeded","resets_at":`+stamp+`}}`))
		if e.retryAfter < 59*time.Minute || e.retryAfter > time.Hour {
			t.Fatal(e)
		}
	}
}

func TestBackoffAndRecovery(t *testing.T) {
	r, ch := livePolicy(t)
	sb := ch["sandbase"]
	sb.Concurrency = 3
	r.channels = []*channel{sb}
	q := &chat{}
	for i, wait := range []time.Duration{30, 60, 120, 240, 300, 300} {
		s, _, err := r.acquire(t.Context(), q, nil)
		if err != nil {
			t.Fatal(i, err)
		}
		if i > 0 {
			if _, _, err = r.acquire(t.Context(), q, nil); err == nil {
				t.Fatal("multiple recovery probes")
			}
		}
		r.finish(s, q, failed(503), 1)
		if diff := time.Until(sb.quota.Cooldown) - wait*time.Second; diff > 0 || diff < -time.Second {
			t.Fatal(i, diff)
		}
		if _, _, err = r.acquire(t.Context(), q, nil); err == nil {
			t.Fatal("tried during cooldown")
		}
		sb.quota.Cooldown = time.Time{}
	}
	s, _, err := r.acquire(t.Context(), q, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.finish(s, q, outcome{code: 200}, 1)
	if sb.quota.Failures != 0 {
		t.Fatal("did not recover")
	}
}
