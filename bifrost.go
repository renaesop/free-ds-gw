package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
)

// One Bifrost provider and one key per quota pool. The scheduler owns retries,
// so a single reservation corresponds to a single SDK attempt.
type account struct {
	config    *config
	providers map[schemas.ModelProvider]provider
}

func newBifrost(c *config, active []provider) (*bifrost.Bifrost, error) {
	a := &account{c, make(map[schemas.ModelProvider]provider)}
	for _, p := range active {
		a.providers[schemas.ModelProvider(p.Name)] = p
	}
	client, err := bifrost.Init(context.Background(), schemas.BifrostConfig{
		Account: a, Logger: bifrost.NewDefaultLogger(schemas.LogLevelWarn), InitialPoolSize: 16,
	})
	if err != nil {
		return nil, err
	}
	for name := range a.providers {
		if client.GetProviderByKey(name) == nil {
			client.Shutdown()
			return nil, fmt.Errorf("Bifrost failed to register %s", name)
		}
	}
	return client, nil
}

func (a *account) GetConfiguredProviders() ([]schemas.ModelProvider, error) {
	var keys []schemas.ModelProvider
	for name := range a.providers {
		keys = append(keys, name)
	}
	return keys, nil
}

func (a *account) GetKeysForProvider(_ context.Context, name schemas.ModelProvider) ([]schemas.Key, error) {
	p, ok := a.providers[name]
	if !ok {
		return nil, errors.New("unknown provider")
	}
	return []schemas.Key{{ID: p.Name, Name: p.Name, Value: schemas.SecretVar{Val: strings.TrimSpace(os.Getenv(p.KeyEnv))},
		Models: schemas.WhiteList{p.Model}, Weight: 1}}, nil
}

func (a *account) GetConfigForProvider(name schemas.ModelProvider) (*schemas.ProviderConfig, error) {
	p, ok := a.providers[name]
	if !ok {
		return nil, errors.New("unknown provider")
	}
	return &schemas.ProviderConfig{
		ProxyConfig: &schemas.ProxyConfig{Type: schemas.EnvProxy},
		NetworkConfig: schemas.NetworkConfig{
			BaseURL: p.BaseURL, DefaultRequestTimeoutInSeconds: a.config.Timeout,
			StreamIdleTimeoutInSeconds: a.config.Idle, MaxRetries: 0,
			// HTTP is only used by loopback integration tests. File config requires HTTPS.
			AllowPrivateNetwork: strings.HasPrefix(p.BaseURL, "http://127.0.0.1:"),
		},
		ConcurrencyAndBufferSize: schemas.ConcurrencyAndBufferSize{Concurrency: p.Concurrency, BufferSize: p.Concurrency},
		CustomProviderConfig:     &schemas.CustomProviderConfig{BaseProviderType: schemas.OpenAI},
	}, nil
}

type upstream struct {
	code    int
	headers map[string]string
	body    io.Reader
}

// Use Bifrost's OpenAI passthrough so reasoning_content, tool payloads and
// provider-specific cache counters survive both JSON and SSE round trips.
func call(ctx context.Context, client *bifrost.Bifrost, p provider, body []byte, stream bool) (upstream, error) {
	bc := schemas.NewBifrostContext(ctx, schemas.NoDeadline)
	name := schemas.ModelProvider(p.Name)
	req := &schemas.BifrostPassthroughRequest{
		Model: p.Model, Method: http.MethodPost, UpstreamURL: p.BaseURL, Path: "/chat/completions",
		Body: body, SafeHeaders: map[string]string{"Content-Type": "application/json", "Accept-Encoding": "identity"},
	}
	if !stream {
		r, e := client.Passthrough(bc, name, req)
		if e != nil {
			return upstream{}, errors.New(e.GetErrorString())
		}
		return upstream{r.StatusCode, r.Headers, bytes.NewReader(r.Body)}, nil
	}
	ch, e := client.PassthroughStream(bc, name, req)
	if e != nil {
		return upstream{}, errors.New(e.GetErrorString())
	}
	r := &chunkReader{ctx: ctx, ch: ch}
	first, err := r.next()
	if err != nil {
		return upstream{}, err
	}
	r.pending = first.Body
	return upstream{first.StatusCode, first.Headers, r}, nil
}

// Bifrost chunks are transport reads. An SSE event may span multiple chunks.
type chunkReader struct {
	ctx     context.Context
	ch      <-chan *schemas.BifrostStreamChunk
	pending []byte
}

func (r *chunkReader) next() (*schemas.BifrostPassthroughResponse, error) {
	select {
	case <-r.ctx.Done():
		return nil, r.ctx.Err()
	case chunk, ok := <-r.ch:
		if !ok {
			return nil, io.EOF
		}
		if chunk == nil || chunk.BifrostPassthroughResponse == nil {
			return nil, io.ErrUnexpectedEOF
		}
		return chunk.BifrostPassthroughResponse, nil
	}
}

func (r *chunkReader) Read(buf []byte) (int, error) {
	for len(r.pending) == 0 {
		v, err := r.next()
		if err != nil {
			return 0, err
		}
		r.pending = v.Body
	}
	n := copy(buf, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}
