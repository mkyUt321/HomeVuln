package feed

import (
	"fmt"
	"time"

	"homevuln/internal/dataset"
)

// Level は鮮度の警告の強さ。
type Level string

const (
	Fresh   Level = "ok"
	Caution Level = "caution"
	Stale   Level = "stale"
)

// 警告を出す日数。
const (
	cautionAfter = 3 * 24 * time.Hour
	staleAfter   = 14 * 24 * time.Hour
	sourceAfter  = 7 * 24 * time.Hour
)

// Freshness はデータの古さ。
type Freshness struct {
	Level    Level    `json:"level"`
	Messages []string `json:"messages,omitempty"`
}

// CheckFreshness は自動更新の停止と、データ源側の停止を調べる。
func CheckFreshness(m *dataset.Manifest, now time.Time) Freshness {
	f := Freshness{Level: Fresh}
	days := func(d time.Duration) int { return int(d.Hours() / 24) }
	switch age := now.Sub(m.CheckedAt); {
	case age > staleAfter:
		f.Level = Stale
		f.Messages = append(f.Messages, fmt.Sprintf("【重要】脆弱性データの自動更新が %d 日間止まっています。新しい脆弱性は反映されていません。", days(age)))
	case age > cautionAfter:
		f.Level = Caution
		f.Messages = append(f.Messages, fmt.Sprintf("脆弱性データの自動更新が %d 日間行われていません。新しい脆弱性が反映されていない可能性があります。", days(age)))
	}
	for _, s := range m.Sources {
		if !s.Updated.IsZero() && m.CheckedAt.Sub(s.Updated) > sourceAfter {
			f.Messages = append(f.Messages, fmt.Sprintf("参考: 提供元 %s の更新が %s から止まっています。", s.Name, s.Updated.Local().Format("2006-01-02")))
		}
		if s.Note != "" {
			f.Messages = append(f.Messages, "参考: "+s.Note)
		}
	}
	return f
}
