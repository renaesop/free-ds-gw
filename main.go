package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/maximhq/bifrost/core"
)

type gateway struct {
	router *router
	client *bifrost.Bifrost
	key    string
}

func (g *gateway) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]bool{"ok": true}) })
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"object": "list", "data": []any{
			map[string]string{"id": publicModel, "object": "model", "owned_by": "deepseek"},
			map[string]string{"id": "deepseek-flash", "object": "model", "owned_by": "deepseek"},
		}})
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, g.router.status(time.Now())) })
	mux.HandleFunc("POST /v1/chat/completions", g.chat)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != "/healthz" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+g.key)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, 401, "authentication_error", "invalid gateway API key")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, kind, msg string) {
	writeJSON(w, code, map[string]any{"error": map[string]string{"type": kind, "message": msg, "code": kind}})
}

func (g *gateway) chat(w http.ResponseWriter, r *http.Request) {
	if !g.router.config.Windows.open(time.Now().In(g.router.config.zone)) {
		writeError(w, 403, "outside_hours", "gateway is outside its configured hours")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		writeError(w, 413, "invalid_request_error", "cannot read request or request larger than 16 MiB")
		return
	}
	q, err := parseChat(data, r.Header)
	if err != nil {
		writeError(w, 400, "invalid_request_error", err.Error())
		return
	}
	id := rand.Text()
	w.Header().Set("X-Request-ID", id)
	tried := map[string]bool{}
	var last outcome
	for {
		sel, retry, err := g.router.acquire(r.Context(), q, tried)
		if err != nil {
			switch {
			case r.Context().Err() != nil:
				return
			case errors.Is(err, errClosed):
				writeError(w, 403, "outside_hours", err.Error())
			case errors.Is(err, errStorage):
				writeError(w, 503, "quota_store_error", err.Error())
			default:
				if retry == 0 && last.code == 429 {
					retry = max(last.retryAfter, 5*time.Second)
				}
				if retry > 0 {
					w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retry.Seconds()))))
				}
				writeError(w, 503, "no_provider_available", "no eligible upstream currently available")
			}
			return
		}
		p := sel.ch.provider
		tried[p.Name] = true
		w.Header().Set("X-Gateway-Provider", p.Name)
		w.Header().Set("X-Gateway-Tier", p.Tier)
		w.Header().Set("X-Gateway-Attempts", strconv.Itoa(len(tried)))
		w.Header().Set("X-Gateway-Sticky", strconv.FormatBool(sel.sticky))
		w.Header().Set("X-Gateway-Switched", strconv.FormatBool(sel.switched))
		started := time.Now()
		last = g.attempt(w, r.Context(), q, p)
		if r.Context().Err() != nil && last.code != 200 {
			last = outcome{code: 499}
		}
		g.router.finish(sel, q, last, len(tried))
		slog.Info("chat", "id", id, "provider", p.Name, "tier", p.Tier, "attempt", len(tried), "sticky", sel.sticky,
			"switched", sel.switched, "status", last.code, "reason", last.reason, "retry_after", last.retryAfter, "elapsed_ms", time.Since(started).Milliseconds())
		if last.started || r.Context().Err() != nil {
			return
		}
		if !last.retry {
			writeError(w, last.code, "invalid_request_error", "upstream rejected request, check messages and parameters")
			return
		}
	}
}

func run() error {
	file := flag.String("config", "config.json", "gateway configuration")
	listen := flag.String("listen", "127.0.0.1:8787", "HTTP listen address")
	state := flag.String("state", "data/quota.db", "quota state file")
	check := flag.Bool("check", false, "validate configuration without calling providers")
	flag.Parse()
	c, err := loadConfig(*file)
	if err != nil {
		return err
	}
	active := c.active()
	var names []string
	for _, p := range active {
		names = append(names, p.Name)
	}
	slog.Info("configuration valid", "active", names, "paid_enabled", c.AllowPaid)
	if *check {
		return nil
	}
	key := strings.TrimSpace(os.Getenv("GATEWAY_API_KEY"))
	if len(key) < 16 {
		return errors.New("set GATEWAY_API_KEY to at least 16 random characters")
	}
	if len(active) == 0 {
		return errors.New("no active upstream, configure a provider key (see .env.example)")
	}
	if err = os.MkdirAll(filepath.Dir(*state), 0700); err != nil {
		return err
	}
	router, err := openRouter(c, active, *state)
	if err != nil {
		return err
	}
	defer router.db.Close()
	client, err := newBifrost(c, active)
	if err != nil {
		return err
	}
	defer client.Shutdown()
	g := gateway{router: router, client: client, key: key}
	srv := &http.Server{Addr: *listen, Handler: g.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 45 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 32 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	finished := make(chan error, 1)
	go func() { finished <- srv.ListenAndServe() }()
	slog.Info("gateway listening", "address", *listen)
	select {
	case err := <-finished:
		return err
	case <-ctx.Done():
		stop()
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			return srv.Close()
		}
		return nil
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
