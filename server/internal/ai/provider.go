// Package ai provides LLM-assisted analysis with strict prompt-injection
// defences. AI output is advisory only: nothing in this package can trigger
// a response action.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/andyredo/ai-edr/server/internal/config"
)

// Request is one single-turn completion.
type Request struct {
	System    string
	User      string
	MaxTokens int
}

// Provider is the minimal LLM interface.
type Provider interface {
	Name() string
	Complete(ctx context.Context, r Request) (string, error)
}

var ErrDisabled = errors.New("ai provider not configured")

// Noop is the disabled provider; the service then uses heuristics only.
type Noop struct{}

func (Noop) Name() string { return "none" }
func (Noop) Complete(context.Context, Request) (string, error) {
	return "", ErrDisabled
}

// NewProvider builds a provider from config. API keys are read from the
// environment only and are never logged.
func NewProvider(c config.AI) (Provider, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	hc := &http.Client{Timeout: timeout}
	switch c.Provider {
	case "", "none":
		return Noop{}, nil
	case "anthropic":
		env := c.APIKeyEnv
		if env == "" {
			env = "ANTHROPIC_API_KEY"
		}
		key := os.Getenv(env)
		if key == "" {
			return nil, fmt.Errorf("ai.provider anthropic requires env %s", env)
		}
		base := c.BaseURL
		if base == "" {
			base = "https://api.anthropic.com"
		}
		model := c.Model
		if model == "" {
			model = "claude-sonnet-5-5"
		}
		return &Anthropic{BaseURL: strings.TrimRight(base, "/"), Model: model, key: key, hc: hc}, nil
	case "openai":
		base := c.BaseURL
		if base == "" {
			base = "https://api.openai.com/v1"
		}
		env := c.APIKeyEnv
		if env == "" {
			env = "OPENAI_API_KEY"
		}
		if c.Model == "" {
			return nil, errors.New("ai.model is required for openai-compatible providers")
		}
		return &OpenAICompat{BaseURL: strings.TrimRight(base, "/"), Model: c.Model, key: os.Getenv(env), hc: hc}, nil
	}
	return nil, fmt.Errorf("unknown ai provider %q", c.Provider)
}

func doJSON(ctx context.Context, hc *http.Client, url string, headers map[string]string, body any, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("provider request failed: %w", stripURLErr(err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		msg := string(data)
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("provider http %d: %s", resp.StatusCode, strings.Map(func(r rune) rune {
			if r < 0x20 {
				return ' '
			}
			return r
		}, msg))
	}
	return json.Unmarshal(data, out)
}

func stripURLErr(err error) error {
	var ue interface{ Unwrap() error }
	if errors.As(err, &ue) && ue.Unwrap() != nil {
		return ue.Unwrap()
	}
	return err
}

// Anthropic implements the Messages API.
type Anthropic struct {
	BaseURL string
	Model   string
	key     string
	hc      *http.Client
}

func (a *Anthropic) Name() string { return "anthropic:" + a.Model }

func (a *Anthropic) Complete(ctx context.Context, r Request) (string, error) {
	if r.MaxTokens <= 0 {
		r.MaxTokens = 1500
	}
	body := map[string]any{
		"model": a.Model, "max_tokens": r.MaxTokens, "system": r.System,
		"messages": []map[string]any{{"role": "user", "content": r.User}},
	}
	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	err := doJSON(ctx, a.hc, a.BaseURL+"/v1/messages", map[string]string{"x-api-key": a.key, "anthropic-version": "2023-06-01"}, body, &out)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for _, c := range out.Content {
		if c.Type == "text" {
			sb.WriteString(c.Text)
		}
	}
	if sb.Len() == 0 {
		return "", errors.New("provider returned no text")
	}
	return sb.String(), nil
}

// OpenAICompat implements /chat/completions (OpenAI, Ollama, vLLM, LM Studio...).
type OpenAICompat struct {
	BaseURL string
	Model   string
	key     string
	hc      *http.Client
}

func (o *OpenAICompat) Name() string { return "openai:" + o.Model }

func (o *OpenAICompat) Complete(ctx context.Context, r Request) (string, error) {
	if r.MaxTokens <= 0 {
		r.MaxTokens = 1500
	}
	body := map[string]any{
		"model": o.Model, "max_tokens": r.MaxTokens, "temperature": 0,
		"messages": []map[string]any{{"role": "system", "content": r.System}, {"role": "user", "content": r.User}},
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	h := map[string]string{}
	if o.key != "" {
		h["Authorization"] = "Bearer " + o.key
	}
	if err := doJSON(ctx, o.hc, o.BaseURL+"/chat/completions", h, body, &out); err != nil {
		return "", err
	}
	if len(out.Choices) == 0 || out.Choices[0].Message.Content == "" {
		return "", errors.New("provider returned no text")
	}
	return out.Choices[0].Message.Content, nil
}
