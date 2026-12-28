package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata"
)

type window struct{ start, end int }

func (w *window) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	a, b, _ := strings.Cut(s, "-")
	parse := func(v string) int {
		t, err := time.Parse("15:04", v)
		if err != nil || len(v) != 5 {
			return -1
		}
		return t.Hour()*60 + t.Minute()
	}
	w.start, w.end = parse(a), parse(b)
	if b == "24:00" {
		w.end = 1440
	}
	if w.start < 0 || w.end < 0 || w.start == w.end {
		return fmt.Errorf("invalid time window %q, use HH:MM-HH:MM", s)
	}
	return nil
}

type windows []window

func (ws windows) open(t time.Time) bool {
	if ws == nil {
		return true
	}
	m := t.Hour()*60 + t.Minute()
	for _, w := range ws {
		if w.start < w.end && w.start <= m && m < w.end ||
			w.start > w.end && (m >= w.start || m < w.end) {
			return true
		}
	}
	return false
}

type config struct {
	Timezone      string     `json:"timezone"`
	Windows       windows    `json:"windows"`
	StickyMinutes int        `json:"sticky_minutes"`
	StickyWaitMS  int        `json:"sticky_wait_ms"`
	QueueWaitMS   int        `json:"queue_wait_ms"`
	LongBytes     int        `json:"long_request_bytes"`
	Timeout       int        `json:"attempt_timeout_seconds"`
	Idle          int        `json:"stream_idle_seconds"`
	AllowPaid     bool       `json:"allow_paid"`
	Providers     []provider `json:"providers"`
	zone          *time.Location
}

type provider struct {
	Name           string    `json:"name"`
	Tier           string    `json:"tier"`
	KeyEnv         string    `json:"key_env"`
	BaseURL        string    `json:"base_url"`
	Model          string    `json:"model"`
	PreferLong     bool      `json:"prefer_long"`
	PreferPrefix   int       `json:"prefer_prefix_bytes"`
	DailyReserve   int       `json:"daily_reserve"`
	FallbackOnly   bool      `json:"fallback_only"`
	BackoffSeconds int       `json:"backoff_seconds"`
	RPM            int       `json:"rpm"`
	Concurrency    int       `json:"concurrency"`
	Daily          int       `json:"daily_requests"`
	ResetTimezone  string    `json:"reset_timezone"`
	Windows        windows   `json:"windows"`
	StreamOnly     bool      `json:"stream_only"`
	MaxBytes       int       `json:"max_request_bytes"`
	MaxOutput      int       `json:"max_output_tokens"`
	ExpiresAt      time.Time `json:"expires_at"`
	OpenRouterOnly string    `json:"openrouter_only"`
	resetZone      *time.Location
}

func (p provider) paid() bool { return p.Tier == "paid" }
func (p provider) open(t time.Time) bool {
	return p.Windows.open(t) && (p.ExpiresAt.IsZero() || t.Before(p.ExpiresAt))
}

func loadConfig(file string) (*config, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c config
	if err = dec.Decode(&c); err != nil {
		return nil, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("unexpected content after config")
	}
	if c.Timezone == "" || c.StickyMinutes < 1 || c.StickyMinutes > 10080 || c.StickyWaitMS < 0 ||
		c.QueueWaitMS < c.StickyWaitMS || c.QueueWaitMS > 60000 || c.LongBytes < 1 ||
		c.Timeout < 1 || c.Timeout > 3600 || c.Idle < 1 || c.Idle > 3600 || len(c.Providers) == 0 {
		return nil, fmt.Errorf("check timezone, timeouts, sticky/queue settings, request size and providers")
	}
	c.zone, err = time.LoadLocation(c.Timezone)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	validName := regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
	validKey := regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	paid := 0
	for i := range c.Providers {
		p := &c.Providers[i]
		if !validName.MatchString(p.Name) || seen[p.Name] || !validKey.MatchString(p.KeyEnv) || p.KeyEnv == "GATEWAY_API_KEY" || p.Model == "" {
			return nil, fmt.Errorf("invalid or duplicate provider, model or key_env at index %d", i)
		}
		seen[p.Name] = true
		u, err := url.Parse(p.BaseURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("%s needs an HTTPS base_url without credentials or query", p.Name)
		}
		if p.RPM < 1 || p.RPM > 100000 || p.Concurrency < 1 || p.Concurrency > 1024 || p.Daily < 0 || p.MaxBytes < 0 || p.MaxOutput < 0 {
			return nil, fmt.Errorf("%s has invalid limits", p.Name)
		}
		if p.PreferPrefix < 0 || p.PreferPrefix > maxBody || (p.MaxBytes > 0 && p.PreferPrefix > p.MaxBytes) ||
			p.DailyReserve < 0 || p.DailyReserve > p.Daily || p.BackoffSeconds < 0 || p.BackoffSeconds > 300 {
			return nil, fmt.Errorf("%s has invalid routing settings", p.Name)
		}
		switch p.Tier {
		case "paid":
			paid++
			if paid > 2 || p.Daily < 1 || p.MaxOutput < 1 {
				return nil, fmt.Errorf("allow at most two paid providers, each with daily_requests and max_output_tokens")
			}
		case "free":
			model := strings.ToLower(p.Model)
			if !strings.HasSuffix(model, ":free") && !strings.HasSuffix(model, "-free") {
				return nil, fmt.Errorf("%s must use an explicit free model ID", p.Name)
			}
		case "evaluation":
			// ModelScope's :auto variant can route to external providers.
			amd := p.BaseURL == "https://developer.amd.com.cn/radeon/api/v1" && p.Model == "DeepSeek-V4.1-Flash-1214"
			modelscope := p.BaseURL == "https://api-inference.modelscope.cn/v1" && p.Model == "deepseek-ai/DeepSeek-V4.1-Flash-1214"
			if !amd && !modelscope {
				return nil, fmt.Errorf("unsupported evaluation endpoint or model for %s", p.Name)
			}
		default:
			return nil, fmt.Errorf("unknown tier for %s", p.Name)
		}
		p.resetZone = c.zone
		if p.ResetTimezone != "" {
			p.resetZone, err = time.LoadLocation(p.ResetTimezone)
			if err != nil {
				return nil, err
			}
		}
	}
	return &c, nil
}

// Only instantiate SDK providers whose credentials and billing policy permit use.
func (c *config) active() []provider {
	var active []provider
	for _, p := range c.Providers {
		if (!p.paid() || c.AllowPaid) && strings.TrimSpace(os.Getenv(p.KeyEnv)) != "" {
			active = append(active, p)
		}
	}
	return active
}
