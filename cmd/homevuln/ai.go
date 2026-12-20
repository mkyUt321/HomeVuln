package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"homevuln/internal/llm"
	"homevuln/internal/rag"
	"homevuln/internal/report"
)

const (
	aiBatch = 5 // 1回の呼び出しで解説してもらうソフトの数
	aiCVEs  = 5 // ソフトごとに送るCVEの上限

	retryHint = "別のキーでやり直すには、HomeVuln をもう一度実行してください。"
)

// providerForKey はキーの形から接続先を決める（テストで差し替える）。
var providerForKey = llm.ForKey

// addExplanations は、利用者が希望した場合だけAIの解説を追加する。
// 失敗しても診断結果は変わらない。
func addExplanations(ctx context.Context, ui *console, d data, rep *report.Report) {
	if len(rep.Affected) == 0 {
		return
	}
	if !ui.interactive {
		rep.AI.Note = "対話できないため、AIの解説は使いませんでした。"
		return
	}
	client, err := askKey(ui, rep)
	if err == nil && client != nil {
		err = explain(ctx, ui, client, d, rep)
	}
	if err != nil {
		rep.AI.Note = "AIの解説は追加できませんでした: " + err.Error()
		fmt.Println(rep.AI.Note)
		fmt.Println("診断の結果だけでレポートを作ります。")
		if errors.Is(err, llm.ErrKey) {
			fmt.Println(retryHint)
		}
	}
}

// askKey は、ダブルクリックで使う人への唯一の質問。
// キーを入力して Enter が送信への同意で、何も入力しなければ何も送らない。
// 環境変数のキーは使わない。
func askKey(ui *console, rep *report.Report) (*llm.Client, error) {
	fmt.Println("\nAI にやさしい言葉で解説してもらえます。")
	fmt.Printf("使う場合は、影響があるソフト %d 件の名前・版と脆弱性の情報を AI サービスに送ります。\n\n", len(rep.Affected))
	// 一覧は llm.ForKey の判定と合わせる
	fmt.Println("使える API キー:")
	fmt.Println("  OpenRouter（sk-or- で始まる）")
	fmt.Println("  Anthropic （sk-ant- で始まる）")
	fmt.Println("  OpenAI    （そのほかの sk- で始まる）")
	fmt.Println("\n  使う　　: キーを貼り付けて Enter")
	fmt.Println("  使わない: そのまま Enter")
	fmt.Println("（右クリックで貼り付け。キーは表示も保存もしません）")
	key, err := ui.secret("> ")
	if err != nil {
		return nil, err
	}
	if key = strings.TrimSpace(key); key == "" {
		return nil, nil
	}
	p, ok := providerForKey(key)
	if !ok {
		rep.AI.Note = "入力されたキーは使えないため、AIの解説は使いませんでした（使えるのは OpenRouter・Anthropic・OpenAI の sk- で始まるキーです）。"
		fmt.Println("このキーは使えません。使えるのは、上の3社の sk- で始まるキーです。")
		fmt.Println("何も送らず、AI の解説なしでレポートを作ります。")
		fmt.Println(retryHint)
		return nil, nil
	}
	return llm.NewClient(p, key)
}

// explain は影響があるすべてのソフトの解説を、aiBatch 件ずつ作る。
// 1件も作れなかった場合だけエラーを返す。
func explain(ctx context.Context, ui *console, client *llm.Client, d data, rep *report.Report) error {
	host, err := llm.Host(client.Provider.BaseURL)
	if err != nil {
		return err
	}
	fmt.Printf("\n%s（%s）を使って解説を作ります。\n", client.Provider.Label, host)
	text, err := d.client.Text(ctx, d.manifest)
	if err != nil {
		return err
	}

	total := len(rep.Affected)
	batches := (total + aiBatch - 1) / aiBatch
	added, rejected, failures := 0, 0, 0
	asked := false
	var lastErr error
	for n := 0; n < batches; n++ {
		start, end := n*aiBatch, min((n+1)*aiBatch, total)
		fmt.Printf("解説を作っています（%d/%d）…数十秒かかることがあります\n", n+1, batches)
		facts := makeFacts(text, rep.Affected[start:end], start)
		res, err := client.Explain(ctx, facts)
		if errors.Is(err, llm.ErrDataPolicy) && !asked {
			asked = true
			fmt.Println(err)
			if ui.yes("入力の保存・学習を許可している提供元も使って、もう一度送りますか？") {
				client.Provider.DenyData = false
				res, err = client.Explain(ctx, facts)
			}
		}
		if err != nil {
			lastErr = err
			failures++
			// 繰り返しても直らない失敗では、残りを送らない
			if errors.Is(err, llm.ErrDataPolicy) || errors.Is(err, llm.ErrKey) || failures >= 2 {
				break
			}
			fmt.Println("この分は作れませんでした:", err)
			continue
		}
		failures = 0
		for i := start; i < end; i++ {
			if e, ok := res.Items["item"+strconv.Itoa(i)]; ok {
				rep.Affected[i].Explanation = &report.Explanation{Overview: e.Overview, Impact: e.Impact, Action: e.Action, Refs: e.Refs}
				added++
			}
		}
		rejected += len(res.Rejected)
		for _, r := range res.Rejected {
			fmt.Println("    表示しない解説:", r)
		}
	}
	if added == 0 {
		if lastErr != nil {
			return lastErr
		}
		if rejected == 0 {
			return errors.New("AIの出力に解説がありませんでした")
		}
	}

	rep.AI.Used = added > 0
	if rep.AI.Used {
		rep.AI.Provider, rep.AI.Model = client.Provider.Label, client.Provider.Model
	}
	if missing := total - added; missing > 0 {
		note := fmt.Sprintf("影響があるソフト %d 件のうち %d 件は、AIの解説がありません。", total, missing)
		if rejected > 0 {
			note += fmt.Sprintf("元の情報にない内容を含んだ解説 %d 件は表示していません。", rejected)
		}
		if lastErr != nil {
			note += "理由: " + lastErr.Error()
		}
		rep.AI.Note = note
		fmt.Println(note)
	}
	fmt.Printf("AIの解説を %d 件追加しました。\n", added)
	return nil
}

// makeFacts は送る内容を作る。offset はレポート全体での位置。
func makeFacts(text []byte, items []report.Item, offset int) []llm.Fact {
	var facts []llm.Fact
	for i, it := range items {
		product := strings.Join(it.Products, ", ")
		f := llm.Fact{Key: "item" + strconv.Itoa(offset+i), Product: product, Version: it.Version, Action: it.Action,
			KEVCount: it.KEVCount, Evidence: rag.Select(text, product, it.Findings)}
		for _, c := range it.Findings[:min(len(it.Findings), aiCVEs)] {
			f.CVEs = append(f.CVEs, llm.CVEFact{ID: c.CVE, CVSS: c.Score, KEV: c.KEV, Fixed: c.Fixed})
		}
		facts = append(facts, f)
	}
	return facts
}
