package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// This opt-in test spends free quota. Run it with the gateway stopped so both
// use the same durable counter file. Never log payloads, keys or response bodies.
func TestLiveFree(t *testing.T) {
	if os.Getenv("FREE_DS_LIVE") != "1" {
		t.Skip("requires FREE_DS_LIVE=1")
	}
	c, err := loadConfig("config.json")
	if err != nil {
		t.Fatal(err)
	}
	if c.AllowPaid {
		t.Fatal("refusing to run with paid routes enabled")
	}
	var active []provider
	for _, p := range c.active() {
		if !p.open(time.Now().In(c.zone)) {
			continue
		}
		if name := os.Getenv("FREE_DS_ONLY"); name != "" && name != p.Name {
			continue
		}
		if p.paid() {
			t.Fatal("unexpected paid route")
		}
		active = append(active, p)
	}
	if len(active) == 0 {
		t.Fatal("no matching free or evaluation key")
	}
	if err = os.MkdirAll("data", 0700); err != nil {
		t.Fatal(err)
	}
	r, err := openRouter(c, active, "data/quota.db")
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	client, err := newBifrost(c, active)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Shutdown()
	g := &gateway{r, client, testKey}
	run := rand.Text()
	var prefix strings.Builder
	fmt.Fprintf(&prefix, "Synthetic prefix %s. This is test data, do not summarize it. Reply with just OK.\n", run)
	for i := 0; i < 110; i++ {
		fmt.Fprintf(&prefix, "Sample %03d uses the blue cedar label and has reference number %05d.\n", i, i*37)
	}
	prompt := func(n int, stream bool) string {
		body, _ := json.Marshal(map[string]any{
			"model": publicModel, "stream": stream, "max_tokens": 96,
			"thinking": map[string]string{"type": "disabled"},
			"messages": []map[string]string{
				{"role": "system", "content": prefix.String()},
				{"role": "user", "content": fmt.Sprintf("Check %d. Reply with only OK.", n)},
			},
		})
		return string(body)
	}
	all := r.channels
	var good []*channel
	for _, ch := range all {
		// Disable cross-provider fallback during availability and cache probes.
		r.channels = []*channel{ch}
		session := run + ch.Name
		for i := 0; i < 3; i++ {
			if i > 0 {
				time.Sleep(5 * time.Second)
			}
			before := ch.stats
			start := time.Now()
			stream := ch.StreamOnly || i == 2 || os.Getenv("FREE_DS_STREAM") == "1"
			w := request(g, prompt(i, stream), "X-Session-ID", session, "X-Free-Only", "true")
			served, content := liveResult(w)
			after := ch.stats
			cached := "unreported"
			if after.Reported > before.Reported {
				cached = fmt.Sprint(after.Cached - before.Cached)
			}
			t.Logf("channel=%s sample=%d stream=%v http=%d completed=%v text=%v model=%s elapsed_ms=%d sticky=%s input=%d hit=%s output=%d", ch.Name, i+1, stream, w.Code,
				after.Successes > before.Successes, content, served, time.Since(start).Milliseconds(), w.Header().Get("X-Gateway-Sticky"), after.Prompt-before.Prompt, cached, after.Output-before.Output)
			if after.Successes == before.Successes {
				t.Errorf("%s sample %d failed", ch.Name, i+1)
				break
			}
			if i == 0 {
				good = append(good, ch)
			}
		}
	}
	if len(good) < 2 {
		t.Log("live cross-provider test requires two responding channels")
		return
	}
	// Lower only the local primary's RPM to its current usage. Do not flood
	// the upstream to manufacture an HTTP 429 or alter the saved config.
	r.channels = good
	first := good[0]
	first.quota.refresh(time.Now(), first.resetZone)
	if len(first.quota.Recent) == 0 {
		t.Log("first channel no longer in rolling window")
		return
	}
	first.RPM = min(first.RPM, len(first.quota.Recent))
	c.QueueWaitMS, c.StickyWaitMS = 0, 0
	w := request(g, prompt(4, true), "X-Session-ID", run+first.Name, "X-Free-Only", "true")
	h := w.Header()
	t.Logf("controlled local RPM limit: from=%s to=%s switched=%s attempts=%s http=%d", first.Name, h.Get("X-Gateway-Provider"), h.Get("X-Gateway-Switched"), h.Get("X-Gateway-Attempts"), w.Code)
	if w.Code != 200 || h.Get("X-Gateway-Switched") != "true" || !strings.HasSuffix(w.Body.String(), "data: [DONE]\n\n") {
		t.Error("incomplete live switch")
	}
}

func liveResult(w *httptest.ResponseRecorder) (string, bool) {
	model := "unreported"
	content := false
	for _, line := range strings.Split(w.Body.String(), "\n") {
		var chunk struct {
			Model   string
			Choices []struct{ Message, Delta struct{ Content string } }
		}
		if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &chunk) != nil {
			continue
		}
		if ok, _ := regexp.MatchString("^[A-Za-z0-9._:/-]{1,100}$", chunk.Model); ok {
			model = chunk.Model
		}
		for _, part := range chunk.Choices {
			if part.Message.Content != "" || part.Delta.Content != "" {
				content = true
			}
		}
	}
	return model, content
}

// Exercise a local 429 before a real upstream, without rate-limiting the
// provider's account. This sends only one request to the selected free route.
func TestLive429(t *testing.T) {
	if os.Getenv("FREE_DS_LIVE_429") != "1" {
		t.Skip("requires FREE_DS_LIVE_429=1")
	}
	c, err := loadConfig("config.json")
	if err != nil || c.AllowPaid {
		t.Fatal("requires free-only configuration")
	}
	var real provider
	for _, p := range c.active() {
		if p.Name == os.Getenv("FREE_DS_ONLY") && !p.paid() && p.open(time.Now().In(c.zone)) {
			real = p
		}
	}
	if real.Name == "" {
		t.Fatal("select a configured free route with FREE_DS_ONLY")
	}
	fail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "75")
		http.Error(w, "controlled 429", http.StatusTooManyRequests)
	}))
	defer fail.Close()
	t.Setenv("LOCAL_FIXTURE_KEY", "local-test-only")
	fixture := provider{Name: "local-429", Tier: "free", KeyEnv: "LOCAL_FIXTURE_KEY", Model: "fixture:free", BaseURL: fail.URL + "/v1", Concurrency: 1, RPM: 1, resetZone: time.UTC}
	routes := []provider{fixture, real}
	client, err := newBifrost(c, routes)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Shutdown()
	if err = os.MkdirAll("data", 0700); err != nil {
		t.Fatal(err)
	}
	r, err := openRouter(c, routes, "data/quota.db")
	if err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	// The synthetic endpoint has no shared quotas or credentials.
	r.channels[0].quota = quota{}
	g := &gateway{r, client, testKey}
	body := strings.TrimSuffix(stream, "}") + `,"thinking":{"type":"disabled"},"max_tokens":96}`
	w := request(g, body, "X-Free-Only", "true")
	h := w.Header()
	t.Logf("controlled 429 then real %s: attempts=%s http=%d completed=%d", real.Name, h.Get("X-Gateway-Attempts"), w.Code, r.channels[1].stats.Successes)
	if r.channels[0].stats.RateLimits != 1 || w.Code != 200 || h.Get("X-Gateway-Attempts") != "2" || r.channels[1].stats.Successes != 1 {
		t.Error("incomplete 429 failover")
	}
}
