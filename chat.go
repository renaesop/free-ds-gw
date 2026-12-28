package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const publicModel = "deepseek-v4.1-flash-1214"
const maxBody = 16 << 20

type chat struct {
	fields           map[string]json.RawMessage
	session          [32]byte
	size, output     int
	prefixBytes      int
	stream, freeOnly bool
}

// Do not let clients inject upstream keys, alternate models, paid plugins,
// provider routing or a fallback list into an aggregator.
var allowedFields = map[string]bool{
	"model": true, "messages": true, "stream": true, "stream_options": true,
	"temperature": true, "top_p": true, "stop": true, "seed": true, "logprobs": true, "top_logprobs": true,
	"max_tokens": true, "max_completion_tokens": true, "frequency_penalty": true, "presence_penalty": true,
	"tools": true, "tool_choice": true, "parallel_tool_calls": true, "response_format": true,
	"thinking": true, "reasoning_effort": true, "prompt_cache_key": true, "user": true, "n": true,
}

func parseChat(data []byte, h http.Header) (*chat, error) {
	q := &chat{size: len(data)}
	if err := json.Unmarshal(data, &q.fields); err != nil {
		return nil, errors.New("expected a JSON object")
	}
	for k := range q.fields {
		if !allowedFields[k] {
			return nil, fmt.Errorf("unsupported parameter %.64q", k)
		}
	}
	var model string
	if json.Unmarshal(q.fields["model"], &model) != nil || model != publicModel && model != "deepseek-flash" {
		return nil, fmt.Errorf("use model %s or deepseek-flash", publicModel)
	}
	if v, ok := q.fields["stream"]; ok && string(v) != "true" && string(v) != "false" {
		return nil, errors.New("stream must be boolean")
	}
	q.stream = string(q.fields["stream"]) == "true"
	if v, ok := q.fields["n"]; ok && string(v) != "1" {
		return nil, errors.New("only n=1 is supported")
	}
	for _, key := range []string{"max_tokens", "max_completion_tokens"} {
		if raw, ok := q.fields[key]; ok {
			if q.output != 0 || json.Unmarshal(raw, &q.output) != nil || q.output <= 0 {
				return nil, errors.New("specify one positive output limit")
			}
		}
	}
	// DeepSeek and all configured relays accept max_tokens. Do not let a
	// relay silently ignore the newer OpenAI name on a paid route.
	if v, ok := q.fields["max_completion_tokens"]; ok {
		q.fields["max_tokens"] = v
		delete(q.fields, "max_completion_tokens")
	}
	if v, ok := q.fields["tools"]; ok {
		var tools []struct{ Type string }
		if json.Unmarshal(v, &tools) != nil {
			return nil, errors.New("tools must be an array")
		}
		for _, tool := range tools {
			if tool.Type != "function" {
				return nil, errors.New("only function tools are supported")
			}
		}
	}
	if v := h.Get("X-Free-Only"); v != "" {
		var err error
		if q.freeOnly, err = strconv.ParseBool(v); err != nil {
			return nil, errors.New("invalid X-Free-Only header")
		}
	}
	var messages []struct {
		Role    string
		Content json.RawMessage
	}
	if json.Unmarshal(q.fields["messages"], &messages) != nil || len(messages) == 0 {
		return nil, errors.New("messages must be a non-empty array")
	}
	for _, m := range messages {
		if m.Role == "" {
			return nil, errors.New("expected chat messages with roles")
		}
	}
	// Estimate reusable input, excluding the user's variable text, images and history.
	q.prefixBytes = len(q.fields["tools"])
	for _, m := range messages {
		if m.Role != "system" && m.Role != "developer" {
			break
		}
		q.prefixBytes += len(m.Content)
	}
	if id := strings.TrimSpace(h.Get("X-Session-ID")); id != "" {
		q.session = sha256.Sum256([]byte("session:" + id))
	} else if v := q.fields["prompt_cache_key"]; v != nil {
		var key string
		if json.Unmarshal(v, &key) != nil || key == "" {
			return nil, errors.New("invalid prompt_cache_key")
		}
		q.session = sha256.Sum256([]byte("cache:" + key))
	} else {
		// A growing chat normally preserves the system prompt and first user message.
		hash := sha256.New()
		for _, m := range messages {
			fmt.Fprintf(hash, "%s\x00%s\x00", m.Role, m.Content)
			if m.Role == "user" {
				break
			}
		}
		copy(q.session[:], hash.Sum(nil))
	}
	return q, nil
}

func (q *chat) payload(p provider) []byte {
	fields := maps.Clone(q.fields)
	fields["model"], _ = json.Marshal(p.Model)
	if p.MaxOutput > 0 && q.output == 0 {
		fields["max_tokens"] = json.RawMessage(strconv.Itoa(p.MaxOutput))
	}
	if p.OpenRouterOnly != "" {
		fields["provider"], _ = json.Marshal(map[string]any{"only": []string{p.OpenRouterOnly}, "allow_fallbacks": false})
	}
	if q.stream && fields["stream_options"] == nil {
		fields["stream_options"] = json.RawMessage(`{"include_usage":true}`)
	}
	data, _ := json.Marshal(fields)
	return data
}

type usage struct {
	Prompt  int64  `json:"prompt_tokens"`
	Output  int64  `json:"completion_tokens"`
	Hit     *int64 `json:"prompt_cache_hit_tokens"`
	Details struct {
		Cached *int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
}

func (u *usage) cache() *int64 {
	if u.Hit != nil {
		return u.Hit
	}
	return u.Details.Cached
}

type outcome struct {
	code           int
	retry, started bool
	retryAfter     time.Duration
	reason         string
	usage          *usage
	points         *dailyPoints
}

func failed(code int) outcome { return outcome{code: code, retry: true} }

func retryDelay(headers map[string]string, now time.Time) time.Duration {
	for k, v := range headers {
		if strings.EqualFold(k, "Retry-After") {
			if n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32); err == nil {
				return time.Duration(n) * time.Second
			}
			if t, err := http.ParseTime(v); err == nil {
				return max(0, t.Sub(now))
			}
		}
	}
	return 0
}

func upstreamError(code int, headers map[string]string, body []byte) outcome {
	res := outcome{code: code, retryAfter: retryDelay(headers, time.Now())}
	var e struct {
		Error struct {
			Code     string
			ResetsAt json.RawMessage `json:"resets_at"`
			Metadata struct {
				Reason            string
				ResetsAt          json.RawMessage `json:"resets_at"`
				RetryAfterSeconds int             `json:"retry_after_seconds"`
			}
		}
		ResetsAt json.RawMessage `json:"resets_at"`
	}
	_ = json.Unmarshal(body, &e)
	// Only retain recognized codes. Human-readable upstream errors may echo
	// credentials, account identifiers or parts of a prompt.
	switch e.Error.Metadata.Reason {
	case "err_free_prompt_cap", "err_free_access_denied", "err_free_rate":
		res.reason = e.Error.Metadata.Reason
		if seconds := e.Error.Metadata.RetryAfterSeconds; seconds > 0 && seconds <= 86400 {
			res.retryAfter = max(res.retryAfter, time.Duration(seconds)*time.Second)
		}
	}
	if res.reason == "" {
		switch e.Error.Code {
		case "daily_usage_exceeded":
			res.reason = e.Error.Code
			for _, raw := range []json.RawMessage{e.Error.ResetsAt, e.Error.Metadata.ResetsAt, e.ResetsAt} {
				if until := parseReset(strings.Trim(string(raw), "\""), time.Now()); !until.IsZero() {
					res.retryAfter = max(res.retryAfter, time.Until(until))
					break
				}
			}
		case "free_model_requires_credits", "context_length_exceeded", "insufficient_quota", "invalid_api_key", "free_rate_limited", "streaming_required":
			res.reason = e.Error.Code
		}
	}
	switch {
	case code == 400:
		res.retry = res.reason == "err_free_prompt_cap" || res.reason == "context_length_exceeded"
	case code == 401, code == 402, code == 403, code == 404, code == 408, code == 413, code == 429, code >= 500:
		res.retry = true
	case code < 400:
		return failed(502)
	}
	return res
}

type envelope struct {
	Choices []json.RawMessage `json:"choices"`
	Usage   *usage            `json:"usage"`
	Error   json.RawMessage   `json:"error"`
}

func validResponse(data []byte) (envelope, bool) {
	var v envelope
	ok := json.Unmarshal(data, &v) == nil && (v.Error == nil || string(v.Error) == "null") && (len(v.Choices) > 0 || v.Usage != nil)
	return v, ok
}

func sendJSON(w http.ResponseWriter, body io.Reader) outcome {
	data, err := io.ReadAll(io.LimitReader(body, maxBody+1))
	if err != nil || len(data) > maxBody {
		return failed(502)
	}
	v, ok := validResponse(data)
	if !ok || len(v.Choices) == 0 {
		return failed(502)
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err = w.Write(data); err != nil {
		return outcome{code: 499, started: true}
	}
	return outcome{code: 200, started: true, usage: v.Usage}
}

// Read complete OpenAI data lines, ignoring keepalives. Before the first
// valid chunk we can switch providers. After it, a retry would splice replies.
func sendStream(w http.ResponseWriter, body io.Reader) outcome {
	s := bufio.NewScanner(body)
	s.Buffer(make([]byte, 4096), maxBody)
	res := failed(502)
	flusher := http.NewResponseController(w)
	for s.Scan() {
		line := bytes.TrimSpace(s.Bytes())
		// SSE producers such as AMD include event IDs after the data line.
		// These fields are transport metadata, not completion payloads.
		if len(line) == 0 || line[0] == ':' || bytes.HasPrefix(line, []byte("event:")) ||
			bytes.HasPrefix(line, []byte("id:")) || bytes.HasPrefix(line, []byte("retry:")) {
			continue
		}
		data, ok := bytes.CutPrefix(line, []byte("data:"))
		if !ok {
			break
		}
		data = bytes.TrimSpace(data)
		if bytes.Equal(data, []byte("[DONE]")) {
			if res.started {
				_, err := io.WriteString(w, "data: [DONE]\n\n")
				if err != nil {
					res.code = 499
				} else {
					res.code = 200
				}
				return res
			}
			break
		}
		v, ok := validResponse(data)
		if !ok || !res.started && len(v.Choices) == 0 {
			break
		}
		if v.Usage != nil {
			// A final billing summary may repeat the token counts but omit
			// the cache detail carried by the preceding usage-only event.
			if res.usage != nil && v.Usage.Prompt == res.usage.Prompt && v.Usage.cache() == nil {
				v.Usage.Hit = res.usage.cache()
			}
			res.usage = v.Usage
		}
		if !res.started {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Accel-Buffering", "no")
			res.started = true
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil || flusher.Flush() != nil {
			return outcome{code: 499, started: true}
		}
	}
	if res.started {
		io.WriteString(w, "data: {\"error\":{\"message\":\"upstream stream interrupted\",\"type\":\"upstream_error\"}}\n\n")
	}
	return res
}

func (g *gateway) attempt(w http.ResponseWriter, ctx context.Context, q *chat, p provider) outcome {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(g.router.config.Timeout)*time.Second)
	defer cancel()
	up, err := call(ctx, g.client, p, q.payload(p), q.stream)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return failed(504)
		}
		return failed(502)
	}
	var res outcome
	if up.code != 200 {
		body, _ := io.ReadAll(io.LimitReader(up.body, 64<<10))
		res = upstreamError(up.code, up.headers, body)
	} else if q.stream {
		res = sendStream(w, up.body)
	} else {
		res = sendJSON(w, up.body)
	}
	if p.BaseURL == "https://developer.amd.com.cn/radeon/api/v1" {
		res.points = readPoints(up.headers, time.Now())
	}
	return res
}
