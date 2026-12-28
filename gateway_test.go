package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testKey = "a-local-test-gateway-key"
	short   = `{"model":"deepseek-flash","messages":[{"role":"user","content":"hello"}]}`
	stream  = `{"model":"deepseek-flash","messages":[{"role":"user","content":"hello"}],"stream":true}`
	answer  = `{"id":"x","object":"chat.completion","model":"served","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"hi","reasoning_content":"thinking"}}],"usage":{"prompt_tokens":100,"completion_tokens":7,"prompt_cache_hit_tokens":80}}`
	chunk   = "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\n"
	done    = "data: [DONE]\n\n"
)

type fake func(http.ResponseWriter, *http.Request)

func setup(t *testing.T, settings func(*config), servers ...fake) *gateway {
	t.Helper()
	c := fixtureConfig(t)
	c.StickyWaitMS = 0
	c.QueueWaitMS = 0
	c.Timeout = 4
	c.LongBytes = 128
	c.Providers = c.Providers[:len(servers)]
	for i, f := range servers {
		p := &c.Providers[i]
		server := httptest.NewServer(http.HandlerFunc(f))
		t.Cleanup(server.Close)
		p.BaseURL = server.URL + "/prefix/v1"
		t.Setenv(p.KeyEnv, "test-"+p.Name)
	}
	if settings != nil {
		settings(c)
	}
	client, err := newBifrost(c, c.active())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Shutdown)
	r, err := openRouter(c, c.active(), filepath.Join(t.TempDir(), "quota.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.db.Close() })
	return &gateway{r, client, testKey}
}

func request(g *gateway, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+testKey)
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	g.handler().ServeHTTP(w, r)
	return w
}

func success(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, answer)
}

func TestSDKMappingAndAffinity(t *testing.T) {
	g := setup(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/prefix/v1/chat/completions" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer test-amd" || r.Header.Get("X-Session-ID") != "" || r.Header.Get("X-Bifrost-API-Key") != "" {
			t.Errorf("unexpected SDK request %s %s headers %v", r.Method, r.URL.Path, r.Header)
		}
		var payload struct{ Model string }
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.Model != "DeepSeek-V4.1-Flash-1214" {
			t.Errorf("unexpected body: %v %v", payload, err)
		}
		success(w, r)
	}, success)
	w := request(g, short, "X-Session-ID", "one", "X-Bifrost-API-Key", "override")
	if w.Code != 200 || w.Body.String() != answer || w.Header().Get("X-Gateway-Provider") != "amd" {
		t.Fatalf("reply %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	long := strings.Replace(short, "hello", strings.Repeat("abcdefgh", 40), 1)
	w = request(g, long, "X-Session-ID", "one")
	if w.Code != 200 || w.Header().Get("X-Gateway-Sticky") != "true" || w.Header().Get("X-Gateway-Provider") != "amd" {
		t.Fatalf("not sticky: %v", w.Header())
	}
	w = request(g, long, "X-Session-ID", "two")
	if w.Header().Get("X-Gateway-Provider") != "sandbase" {
		t.Fatal(w.Header())
	}
	s := g.router.channels[0].stats
	if s.Prompt != 200 || s.Reported != 200 || s.Cached != 160 || s.Sticky != 1 {
		t.Fatalf("stats %+v", s)
	}
}

func TestSDKRateLimitAndFailover(t *testing.T) {
	for _, body := range []string{short, stream} {
		t.Run(fmt.Sprint(body == stream), func(t *testing.T) {
			var calls atomic.Int32
			g := setup(t, nil, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Retry-After", "91")
				http.Error(w, "private provider error", 429)
			}, func(w http.ResponseWriter, r *http.Request) {
				if body == short {
					success(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, ": ping\n\n"+chunk[:14])
				w.(http.Flusher).Flush()
				io.WriteString(w, chunk[14:]+"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"prompt_tokens_details\":{\"cached_tokens\":3}}}\n\n"+done)
			})
			for i := 1; i <= 2; i++ {
				w := request(g, body, "X-Session-ID", fmt.Sprint(i))
				if w.Code != 200 || w.Header().Get("X-Gateway-Attempts") != fmt.Sprint(3-i) || strings.Contains(w.Body.String(), "private") {
					t.Fatalf("response %d %v %s", w.Code, w.Header(), w.Body.String())
				}
				if body == stream && (!strings.HasPrefix(w.Body.String(), chunk) || !strings.HasSuffix(w.Body.String(), done) || !w.Flushed) {
					t.Fatal(w.Body.String())
				}
			}
			ch := g.router.channels[0]
			if calls.Load() != 1 || ch.stats.RateLimits != 1 || time.Until(ch.quota.Cooldown) < 85*time.Second {
				t.Fatalf("calls=%d quota=%+v stats=%+v", calls.Load(), ch.quota, ch.stats)
			}
			if body == stream && g.router.channels[1].stats.Cached != 6 {
				t.Fatal("missing stream usage")
			}
		})
	}
}

func TestStreamingCommitBoundary(t *testing.T) {
	for _, tc := range []struct {
		label, first string
		switches     bool
	}{
		{"empty", ": waiting\n\n", true},
		{"error-before-data", "data: {\"error\":{\"message\":\"secret\"}}\n\n", true},
		{"broken-after-data", chunk, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			var called atomic.Bool
			g := setup(t, nil, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, tc.first)
			}, func(w http.ResponseWriter, _ *http.Request) {
				called.Store(true)
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, chunk+done)
			})
			w := request(g, stream)
			if w.Code != 200 || called.Load() != tc.switches || strings.Contains(w.Body.String(), "secret") ||
				strings.HasSuffix(w.Body.String(), done) != tc.switches || strings.Count(w.Body.String(), "hello") != 1 {
				t.Fatalf("called=%v %d %s", called.Load(), w.Code, w.Body.String())
			}
			if !tc.switches && !strings.Contains(w.Body.String(), "interrupted") {
				t.Fatal("missing interrupt event")
			}
		})
	}
}

func TestErrorsAndAuthorization(t *testing.T) {
	var second atomic.Int32
	g := setup(t, nil, func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "secret", 400) }, func(w http.ResponseWriter, r *http.Request) { second.Add(1); success(w, r) })
	for _, path := range []string{"/v1/models", "/v1/status", "/v1/chat/completions"} {
		w := httptest.NewRecorder()
		g.handler().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 401 {
			t.Fatal(path, w.Code)
		}
	}
	for _, bad := range []string{`{}`, strings.Replace(short, "deepseek-flash", "paid-modelrun/expensive", 1), short[:len(short)-1] + `,"provider":{}}`, short[:len(short)-1] + `,"fallbacks":["expensive"]}`, short[:len(short)-1] + `,"n":5}`} {
		if w := request(g, bad); w.Code != 400 {
			t.Fatal(bad, w.Code)
		}
	}
	if g.router.channels[0].stats.Attempts > 0 {
		t.Fatal("invalid request forwarded")
	}
	w := request(g, short)
	if w.Code != 400 || strings.Contains(w.Body.String(), "secret") || second.Load() > 0 {
		t.Fatal("client error leaked or replayed", w.Code, w.Body.String())
	}
}

func TestPaidOnlyAfterFree(t *testing.T) {
	var paidCalls atomic.Int32
	g := setup(t, func(c *config) {
		c.AllowPaid = true
		p := &c.Providers[0]
		p.Tier = "paid"
		p.Daily = 1
		p.MaxOutput = 4096
		p.OpenRouterOnly = "modelrun/fp4"
		c.Providers[1].Daily = 1
	}, func(w http.ResponseWriter, r *http.Request) {
		paidCalls.Add(1)
		var f struct {
			Max      int `json:"max_tokens"`
			Provider struct {
				Only  []string
				Allow *bool `json:"allow_fallbacks"`
			}
		}
		if json.NewDecoder(r.Body).Decode(&f) != nil || f.Max != 4096 || f.Provider.Allow == nil || *f.Provider.Allow || len(f.Provider.Only) != 1 || f.Provider.Only[0] != "modelrun/fp4" {
			t.Error("missing paid route constraints", f)
		}
		success(w, r)
	}, success)
	if w := request(g, short); w.Code != 200 || paidCalls.Load() != 0 {
		t.Fatal("free not preferred")
	}
	if w := request(g, short, "X-Free-Only", "true"); w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Fatal("free only", w.Code)
	}
	if w := request(g, short[:len(short)-1]+`,"max_tokens":5000}`); w.Code != 503 {
		t.Fatal("paid output cap", w.Code)
	}
	if w := request(g, short); w.Code != 200 || w.Header().Get("X-Gateway-Tier") != "paid" {
		t.Fatal("paid fallback", w.Code)
	}
	if w := request(g, short); w.Code != 503 || paidCalls.Load() != 1 {
		t.Fatal("paid daily quota", w.Code)
	}
}

func TestProtectedConfigAndStatus(t *testing.T) {
	c, err := loadConfig("config.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range c.Providers {
		t.Setenv(p.KeyEnv, "")
	}
	t.Setenv("DEEPSEEK_API_KEY", "provider-secret")
	if len(c.active()) != 0 || c.AllowPaid {
		t.Fatal("paid enabled by default")
	}
	c.AllowPaid = true
	if len(c.active()) != 1 {
		t.Fatal("paid opt-in failed")
	}
	g := setup(t, func(c *config) { c.Windows = windows{} }, success)
	if w := request(g, short); w.Code != 403 || g.router.channels[0].stats.Attempts != 0 {
		t.Fatal("closed gateway")
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/v1/status", nil)
	r.Header.Set("Authorization", "Bearer "+testKey)
	g.handler().ServeHTTP(w, r)
	if w.Code != 200 || strings.Contains(w.Body.String(), "test-amd") || !strings.Contains(w.Body.String(), `"cache_hit_ratio":null`) {
		t.Fatal(w.Body.String())
	}
}

func TestPreResponseFailures(t *testing.T) {
	for _, tc := range []struct {
		code int
		body string
	}{
		{500, "internal"}, {200, "bad json"}, {402, "no credits"},
		{400, `{"error":{"metadata":{"reason":"err_free_prompt_cap"}}}`},
	} {
		t.Run(fmt.Sprint(tc.code), func(t *testing.T) {
			g := setup(t, nil, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.code); io.WriteString(w, tc.body) }, success)
			if w := request(g, short); w.Code != 200 || w.Header().Get("X-Gateway-Attempts") != "2" {
				t.Fatal(w.Code, w.Body.String())
			}
		})
	}
}

func TestFallbackBindingSurvivesRecovery(t *testing.T) {
	var n atomic.Int32
	g := setup(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 2 {
			http.Error(w, "overloaded", 503)
			return
		}
		success(w, r)
	}, success)
	if w := request(g, short); w.Code != 200 {
		t.Fatal(w.Code)
	}
	w := request(g, short)
	if w.Header().Get("X-Gateway-Switched") != "true" || w.Header().Get("X-Gateway-Provider") != "sandbase" {
		t.Fatal(w.Header())
	}
	g.router.channels[0].quota.Cooldown = time.Time{}
	w = request(g, short)
	if w.Header().Get("X-Gateway-Sticky") != "true" || w.Header().Get("X-Gateway-Provider") != "sandbase" || n.Load() != 2 {
		t.Fatal("returned to cold provider", w.Header())
	}
}

func TestChatParameters(t *testing.T) {
	const params = `,"max_completion_tokens":123,"tools":[{"type":"function","function":{"name":"get_result","parameters":{"type":"object"}}}],"response_format":{"type":"json_object"},"thinking":{"type":"enabled"}}`
	q, err := parseChat([]byte(short[:len(short)-1]+params), nil)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(q.payload(provider{Model: "target", MaxOutput: 500}), &body) != nil ||
		string(body["max_tokens"]) != "123" || body["max_completion_tokens"] != nil || !strings.Contains(string(body["tools"]), "get_result") ||
		body["response_format"] == nil || body["thinking"] == nil {
		t.Fatal("fields lost")
	}
	if _, err := parseChat([]byte(short[:len(short)-1]+`,"tools":[{"type":"web_search"}]}`), nil); err == nil {
		t.Fatal("billable server tool forwarded")
	}
}

func TestStreamWithSSEIDsAndBillingSummary(t *testing.T) {
	g := setup(t, nil, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "retry: 2000\r\n", strings.TrimSuffix(chunk, "\n"), "id: 1\n\n")
		fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"prompt_tokens_details\":{\"cached_tokens\":64}}}\nid: 2\n\n")
		fmt.Fprint(w, "data: {\"choices\":[{}],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":2}}\nid: 3\n\nevent: done\n", done)
	})
	w := request(g, stream)
	s := g.router.channels[0].stats
	if !strings.HasSuffix(w.Body.String(), done) || s.Cached != 64 || s.Prompt != 100 || s.Output != 2 || s.Successes != 1 {
		t.Fatalf("SSE result %+v %s", s, w.Body.String())
	}
}
