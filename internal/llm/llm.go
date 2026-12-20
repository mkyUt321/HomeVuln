// Package llm は OpenAI互換の Chat Completions API で説明文を作る（任意の機能）。
package llm

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Provider は接続先の設定。
type Provider struct {
	ID, Label  string
	BaseURL    string
	Model      string
	TokenField string // 出力の上限を指定する項目名
	DenyData   bool   // 入力を保存・学習する事業者を避ける（OpenRouter）
	Effort     string // reasoning_effort（空なら送らない）
	MaxTokens  int    // 出力の上限（0なら maxTokens）
}

// Providers は用意している接続先。貼り付けたキーの形で決まる（ForKey）。
var Providers = []Provider{
	{ID: "openrouter", Label: "OpenRouter", BaseURL: "https://openrouter.ai/api/v1", Model: "anthropic/claude-haiku-5.5", TokenField: "max_completion_tokens", DenyData: true},
	{ID: "openai", Label: "OpenAI", BaseURL: "https://api.openai.com/v1", Model: "gpt-6-luna", TokenField: "max_completion_tokens",
		// 推論の分も上限に含まれる。指定しないと medium になり、本文が空になりうる
		Effort: "low", MaxTokens: 16000},
	{ID: "anthropic", Label: "Anthropic（互換API）", BaseURL: "https://api.anthropic.com/v1", Model: "claude-haiku-5-5", TokenField: "max_tokens"},
}

// ByID は接続先を探す。
func ByID(id string) (Provider, bool) {
	for _, p := range Providers {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}

var keyRE = regexp.MustCompile(`^sk-[A-Za-z0-9_\-]{8,}$`)

// ForKey は API キーの形から接続先を決める。分からない形なら false。
func ForKey(key string) (Provider, bool) {
	switch {
	case !keyRE.MatchString(key):
		return Provider{}, false
	case strings.HasPrefix(key, "sk-or-"):
		return ByID("openrouter")
	case strings.HasPrefix(key, "sk-ant-"):
		return ByID("anthropic")
	}
	return ByID("openai")
}

// Host は送信先の表示用の名前。安全でないURLはエラーにする。
func Host(baseURL string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return "", errors.New("URLの形式が正しくありません")
	}
	if u.Scheme == "https" {
		return u.Host, nil
	}
	h := u.Hostname()
	if ip := net.ParseIP(h); u.Scheme == "http" && (h == "localhost" || ip != nil && ip.IsLoopback()) {
		return u.Host, nil
	}
	return "", errors.New("このPC以外への接続は https にしてください")
}

// Client は1つの接続先への呼び出し。キーはメモリ上だけで持つ。
type Client struct {
	Provider Provider
	Key      string
	HTTP     *http.Client
}

// NewClient は設定を確認してクライアントを作る。
func NewClient(p Provider, key string) (*Client, error) {
	if _, err := Host(p.BaseURL); err != nil {
		return nil, err
	}
	if key == "" {
		return nil, errors.New("APIキーがありません")
	}
	return &Client{Provider: p, Key: key, HTTP: &http.Client{
		Timeout: 2 * time.Minute,
		// キーを別の場所へ送らないように、転送には従わない
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// ErrDataPolicy は、保存・学習を避ける条件に合うモデル提供元がないことを表す。
var ErrDataPolicy = errors.New("入力を保存・学習しない条件では、このモデルを利用できません")

// Message は会話の1件。
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ErrKey は、この API キーでは解説を作れないことを表す。
var ErrKey = errors.New("この API キーは使えません")

const maxTokens = 6000

// Chat は1回の呼び出し。
func (c *Client) Chat(ctx context.Context, msgs []Message) (string, error) {
	limit := cmp.Or(c.Provider.MaxTokens, maxTokens)
	body := map[string]any{"model": c.Provider.Model, "messages": msgs, c.Provider.TokenField: limit}
	if c.Provider.Effort != "" {
		body["reasoning_effort"] = c.Provider.Effort
	}
	if c.Provider.DenyData {
		body["provider"] = map[string]string{"data_collection": "deny"}
	}
	b, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.Provider.BaseURL, "/")+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.Key)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("接続できません: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", c.failure(resp.StatusCode, raw)
	}
	var out struct {
		Choices []struct {
			Message Message `json:"message"`
			Finish  string  `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return "", errors.New("応答の形式が正しくありません")
	}
	text := strings.TrimSpace(out.Choices[0].Message.Content)
	if text == "" {
		return "", fmt.Errorf("応答が空でした（finish_reason=%s）", out.Choices[0].Finish)
	}
	return text, nil
}

func (c *Client) failure(status int, raw []byte) error {
	msg := ""
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &e) == nil {
		msg = e.Error.Message
	}
	if c.Key != "" { // 応答にキーが含まれていても表示しない
		msg = strings.ReplaceAll(msg, c.Key, "***")
	}
	if len(msg) > 300 {
		msg = strings.ToValidUTF8(msg[:300], "")
	}
	if c.Provider.DenyData && (status == 404 || status == 400) && strings.Contains(strings.ToLower(msg), "data policy") {
		return ErrDataPolicy
	}
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%w。受け付けられませんでした。写し間違いや期限切れを確認してください（ほかの会社のキーは使えません。HTTP %d）%s", ErrKey, status, msg)
	case http.StatusPaymentRequired:
		return fmt.Errorf("%w。残高がありません（HTTP 402）%s", ErrKey, msg)
	case http.StatusTooManyRequests:
		return fmt.Errorf("利用回数か利用額の上限に達しました（HTTP 429）%s", msg)
	}
	return fmt.Errorf("APIがエラーを返しました（HTTP %d）%s", status, msg)
}
