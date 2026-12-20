// Package rag は、AIの説明の根拠にする文を検索で選ぶ。
package rag

import (
	"homevuln/internal/dataset"
	"homevuln/internal/ir"
	"homevuln/internal/match"
)

const (
	poolSize = 200 // 検索の対象にするCVEの上限（優先度の高い順）
	byRank   = 2   // 悪用状況と深刻度から必ず入れる件数
	total    = 4   // 1製品あたりの根拠の件数
)

// query は利用者が知りたいこと（影響と悪用の内容）を表す検索語。
const query = "攻撃者 任意のコード実行 情報漏えい 権限昇格 悪用 細工されたファイル 遠隔 " +
	"remote attacker execute arbitrary code information disclosure privilege escalation exploited"

// Evidence は根拠1件。
type Evidence struct {
	CVE  string `json:"cve"`
	Ref  string `json:"ref"` // CVE または JVNDB の番号
	Text string `json:"text"`
}

// Select は影響ありのCVEから根拠を選ぶ。findings は優先度の高い順であること。
// 先頭の byRank 件に、BM25で検索の上位を足す。同じ内容の文は1件にまとめる。
func Select(text []byte, product string, findings []match.Finding) []Evidence {
	pool := findings[:min(len(findings), poolSize)]
	want := map[string]bool{}
	for _, f := range pool {
		want[f.CVE] = true
	}
	texts := dataset.LookupText(text, want)

	var docs []Evidence
	seen := map[string]bool{}
	index := ir.NewIndex(ir.Tokenize)
	for _, f := range pool {
		t := texts[f.CVE]
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		ref := f.CVE
		if f.JVN != "" {
			ref = f.JVN
		}
		docs = append(docs, Evidence{f.CVE, ref, t})
		index.Add(t)
	}
	chosen := map[int]bool{}
	var out []Evidence
	add := func(i int) {
		if !chosen[i] && len(out) < total {
			chosen[i] = true
			out = append(out, docs[i])
		}
	}
	for i := 0; i < min(byRank, len(docs)); i++ {
		add(i)
	}
	for _, h := range index.Search(product+" "+query, len(docs)) {
		add(h.Doc)
	}
	for i := range docs {
		add(i)
	}
	return out
}
