package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"homevuln/internal/dataset"
	"homevuln/internal/feed"
	"homevuln/internal/llm"
	"homevuln/internal/match"
	"homevuln/internal/report"
)

// fakeServers は根拠文の配布元と、OpenAI互換のLLMをまねる。
type fakeServers struct {
	mu        sync.Mutex
	textGets  int
	llmBodies []string
	reply     string
	auths     []string
	fail      func(call int) (status int, message string) // 呼び出しごとの失敗
}

func (f *fakeServers) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/v1/text.gz":
		f.textGets++
		w.Write(textFile())
	case "/api/chat/completions":
		b, _ := io.ReadAll(r.Body)
		f.llmBodies = append(f.llmBodies, string(b))
		f.auths = append(f.auths, r.Header.Get("Authorization"))
		if f.fail != nil {
			if status, message := f.fail(len(f.llmBodies)); status != 0 {
				w.WriteHeader(status)
				json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": message}})
				return
			}
		}
		if f.reply == "" {
			f.answerAll(w, b)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"role": "assistant", "content": f.reply}}}})
	default:
		http.NotFound(w, r)
	}
}

var rawText = []byte("CVE-2025-0001\tAcme Viewer before 2.0 allows remote code execution.\n")

func textFile() []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write(rawText)
	w.Close()
	return b.Bytes()
}

// runAI は「影響あり1件・判定不能1件」のレポートに、キーを入力して説明を追加する。
func runAI(t *testing.T, f *fakeServers) *report.Report {
	t.Helper()
	d, _ := setup(t, f, 0)
	rep := report.New("test", time.Now(), d.manifest, []match.Result{
		{App: match.App{Name: "Acme Viewer SECRET-NAME", Version: "1.0"}, Status: match.Affected, Products: []string{"acme:viewer"}, Version: "1.0",
			Findings: []match.Finding{{CVE: "CVE-2025-0001", Score: 9.8, Fixed: "2.0"}}},
		{App: match.App{Name: "Private Diary", Version: "3.1"}, Status: match.Undetermined, Reason: match.ReasonNoCandidate},
	})
	addExplanations(context.Background(), typed(typedKey, ""), d, rep)
	return rep
}

const good = `{"items":[{"key":"item0","overview":"遠くから命令を実行される恐れがあります。","impact":"PCを乗っ取られることがあります。","action":"2.0 以降に更新してください。","refs":["CVE-2025-0001"]}]}`

func TestExplainSendsOnlyConfirmedFacts(t *testing.T) {
	f := &fakeServers{reply: good}
	rep := runAI(t, f)
	if !rep.AI.Used || rep.Affected[0].Explanation == nil || len(f.llmBodies) != 1 {
		t.Fatalf("説明がない: %+v", rep.AI)
	}
	// 表示名、判定不能のソフト、キーは本文に入れない
	for _, secret := range []string{"SECRET-NAME", "Private Diary", typedKey} {
		if strings.Contains(f.llmBodies[0], secret) {
			t.Errorf("%q を送っている: %s", secret, f.llmBodies[0])
		}
	}
}

func TestExplainFailures(t *testing.T) {
	for name, f := range map[string]*fakeServers{
		"キー拒否":    {fail: func(int) (int, string) { return http.StatusUnauthorized, "bad key " + typedKey }},
		"JSONでない": {reply: "できません"},
		"事実にない内容": {reply: strings.Replace(good, "2.0 以降に", "9.9.9 以降に", 1)},
	} {
		rep := runAI(t, f)
		if rep.AI.Used || rep.Affected[0].Explanation != nil || rep.AI.Note == "" {
			t.Errorf("%s: %+v", name, rep.AI)
		}
		if strings.Contains(rep.AI.Note, typedKey) {
			t.Errorf("%s: キーが表示される: %s", name, rep.AI.Note)
		}
		if len(rep.Affected) != 1 {
			t.Errorf("%s: 判定が変わった", name)
		}
	}
}

// answerAll は、依頼されたすべてのソフトに説明を返す。
func (f *fakeServers) answerAll(w http.ResponseWriter, body []byte) {
	var req struct {
		Messages []struct{ Content string }
	}
	var payload struct {
		Items []struct {
			Key  string
			CVEs []struct{ ID string }
		}
	}
	if json.Unmarshal(body, &req) != nil || len(req.Messages) < 2 || json.Unmarshal([]byte(req.Messages[1].Content), &payload) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var items []map[string]any
	for _, it := range payload.Items {
		items = append(items, map[string]any{"key": it.Key, "overview": "遠くから命令を実行される恐れがあります。",
			"impact": "乗っ取られることがあります。", "action": "最新版に更新してください。", "refs": []string{it.CVEs[0].ID}})
	}
	content, _ := json.Marshal(map[string]any{"items": items})
	json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"role": "assistant", "content": string(content)}}}})
}

// setup は「影響あり n 件」のレポートと、偽の配布元を用意する。
func setup(t *testing.T, f *fakeServers, n int) (data, *report.Report) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	for _, env := range []string{"OPENROUTER_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"} {
		t.Setenv(env, "sk-or-env-0123456789")
	}
	old := providerForKey
	t.Cleanup(func() { providerForKey = old })
	providerForKey = func(key string) (llm.Provider, bool) {
		p, ok := llm.ForKey(key)
		p.BaseURL = srv.URL + "/api"
		return p, ok
	}
	ref := textFile()
	m := &dataset.Manifest{CheckedAt: time.Now(), Text: dataset.FileRef{Name: "text.gz", SHA256: dataset.SHA256Hex(ref), Size: int64(len(ref)), USize: int64(len(rawText))}}
	client := feed.New(srv.URL+"/", nil, version)
	client.AllowHTTP = true
	var results []match.Result
	for i := range n {
		name := "app" + strconv.Itoa(i)
		results = append(results, match.Result{App: match.App{Name: name, Version: "1.0"}, Status: match.Affected,
			Products: []string{"acme:" + name}, Version: "1.0",
			Findings: []match.Finding{{CVE: "CVE-2025-0001", Score: 9.8, Fixed: "2.0"}}})
	}
	return data{client: client, manifest: m}, report.New("test", time.Now(), m, results)
}

func typed(key, answers string) *console {
	return &console{in: bufio.NewReader(strings.NewReader(answers)), interactive: true,
		secret: func(string) (string, error) { return key, nil }}
}

func explained(rep *report.Report) (n int) {
	for _, it := range rep.Affected {
		if it.Explanation != nil {
			n++
		}
	}
	return n
}

const typedKey = "sk-or-v1-typed0123456789"

func TestNoKeyNoRequest(t *testing.T) {
	for _, input := range []string{"", "   ", "y", "n", "AIzaSyExample0123456789"} {
		f := &fakeServers{}
		d, rep := setup(t, f, 2)
		addExplanations(context.Background(), typed(input, ""), d, rep)
		if f.textGets != 0 || len(f.llmBodies) != 0 || rep.AI.Used {
			t.Errorf("入力 %q: キーがないのに通信した: %d %d", input, f.textGets, len(f.llmBodies))
		}
	}
}

func TestExplainsEveryAffectedApp(t *testing.T) {
	f := &fakeServers{}
	d, rep := setup(t, f, 12)
	addExplanations(context.Background(), typed(" "+typedKey+" ", ""), d, rep)
	if len(f.llmBodies) != 3 || f.textGets != 1 || explained(rep) != 12 || !rep.AI.Used || rep.AI.Note != "" {
		t.Fatalf("呼び出し %d, 説明 %d, %+v", len(f.llmBodies), explained(rep), rep.AI)
	}
	for _, a := range f.auths {
		if a != "Bearer "+typedKey {
			t.Errorf("入力したキーを使っていない: %s", a)
		}
	}
}

func TestLaterBatchFails(t *testing.T) {
	f := &fakeServers{fail: func(call int) (int, string) {
		if call == 2 {
			return http.StatusInternalServerError, "broken"
		}
		return 0, ""
	}}
	d, rep := setup(t, f, 12)
	addExplanations(context.Background(), typed(typedKey, ""), d, rep)
	if len(f.llmBodies) != 3 || explained(rep) != 7 || !rep.AI.Used || !strings.Contains(rep.AI.Note, "12 件のうち 5 件") {
		t.Fatalf("呼び出し %d, 説明 %d, %+v", len(f.llmBodies), explained(rep), rep.AI)
	}
}

func TestRejectedKeyStopsAtOnce(t *testing.T) {
	f := &fakeServers{fail: func(int) (int, string) { return http.StatusUnauthorized, "bad key " + typedKey }}
	d, rep := setup(t, f, 12)
	addExplanations(context.Background(), typed(typedKey, ""), d, rep)
	if len(f.llmBodies) != 1 || explained(rep) != 0 || rep.AI.Used || rep.AI.Note == "" || strings.Contains(rep.AI.Note, typedKey) {
		t.Fatalf("呼び出し %d, %+v", len(f.llmBodies), rep.AI)
	}
}

func TestDataPolicyAskedOnce(t *testing.T) {
	f := &fakeServers{fail: func(call int) (int, string) {
		if call == 1 {
			return http.StatusNotFound, "No endpoints found matching your data policy"
		}
		return 0, ""
	}}
	d, rep := setup(t, f, 12)
	addExplanations(context.Background(), typed(typedKey, "y\n"), d, rep)
	if len(f.llmBodies) != 4 || explained(rep) != 12 {
		t.Fatalf("呼び出し %d, 説明 %d, %+v", len(f.llmBodies), explained(rep), rep.AI)
	}
	for _, body := range f.llmBodies[1:] {
		if strings.Contains(body, "data_collection") {
			t.Error("同意後も条件が付いている")
		}
	}
}

func TestReportSavedWhenAIFails(t *testing.T) {
	f := &fakeServers{fail: func(int) (int, string) { return http.StatusInternalServerError, "broken" }}
	d, rep := setup(t, f, 6)
	dir := t.TempDir()
	if err := deliver(context.Background(), options{out: dir, noOpen: true}, typed(typedKey, ""), d, rep); err != nil {
		t.Fatal(err)
	}
	for _, pattern := range []string{"HomeVuln_*.html", "HomeVuln_*.json"} {
		if m, _ := filepath.Glob(filepath.Join(dir, pattern)); len(m) != 1 {
			t.Errorf("%s がない", pattern)
		}
	}
	if rep.Summary.Affected != 6 || rep.AI.Note == "" {
		t.Errorf("%+v %+v", rep.Summary, rep.AI)
	}
}
