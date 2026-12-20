// Package dataset は配布データの形式を定義する。構築側(hvbuild)と利用側(homevuln)で共有する。
package dataset

import "time"

// Schema は配布データの形式の版。互換性のない変更で増やし、公開URLの v<Schema>/ も変える。
const Schema = 1

// Manifest は署名の対象。本体ファイルは sha256 で結び付ける。
type Manifest struct {
	Schema       int               `json:"schema"`
	GeneratedAt  time.Time         `json:"generated_at"` // 本体を構築した日時
	CheckedAt    time.Time         `json:"checked_at"`   // データ源を最後に確認した日時
	MinClient    string            `json:"min_client"`
	Core         FileRef           `json:"core"`
	Text         FileRef           `json:"text"`
	Sources      []Source          `json:"sources"`
	Coverage     Coverage          `json:"coverage"`
	Notices      []string          `json:"notices"`
	Fingerprints map[string]string `json:"fingerprints"`
}

// FileRef は配布ファイル1つ分。Name は manifest と同じ場所からの相対名。
type FileRef struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`  // 圧縮後
	USize  int64  `json:"usize"` // 展開後
}

// Source はデータ源の状態。
type Source struct {
	Name    string    `json:"name"`
	Updated time.Time `json:"updated"` // 提供元の最終更新
	Records int       `json:"records"`
	Note    string    `json:"note,omitempty"`
}

// Coverage はデータの収録範囲。見逃しの説明に使う。
type Coverage struct {
	FirstYear int            `json:"first_year"`
	LastYear  int            `json:"last_year"`
	CVEs      int            `json:"cves"`        // 却下・係争中を除くCVE数
	NoCPE     int            `json:"no_cpe"`      // 製品情報(CPE)も開発元の欄も使えず照合できないCVE数
	Products  int            `json:"products"`    // 照合対象のアプリ製品数
	Ranges    int            `json:"ranges"`      // 版の条件の行数
	ByYear    map[string]int `json:"by_year"`     // 年ごとのCVE数（品質ゲート用）
	CPEByYear map[string]int `json:"cpe_by_year"` // 年ごとのCPE付きCVE数
}

// CVE は照合結果の表示に必要な最小の情報。
type CVE struct {
	ID    string
	Score float64 // 0 は未評価
	KEV   bool
	JVN   string // JVNDB登録番号（なければ空）
}

// Range は「この製品のこの版がこのCVEの対象」という条件1件。
// Windows以外だけに当てはまる条件は、構築時点で取り除いてある。
type Range struct {
	CVE     int    // Core.CVEs の添字
	Ver     string // 空は指定なし(*)、"-" は版の情報なし、それ以外は特定の版
	VSI     string // versionStartIncluding
	VSE     string // versionStartExcluding
	VEI     string // versionEndIncluding
	VEE     string // versionEndExcluding
	Edition string // sw_edition（esr, lts など）
	Unknown bool   // 適用条件を機械的に評価できない
}

// Product はCPEのアプリ製品(vendor:product)。
type Product struct {
	Vendor, Name string
	Alt          []string // 日本語などの別名（JVN由来）
	ranges       []byte   // 遅延デコードする
}

// Key は "vendor:product"。
func (p *Product) Key() string { return p.Vendor + ":" + p.Name }

// Override は製品の同定の例外規則。
type Override struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`                // 表示名の正規表現
	Publisher       string   `json:"publisher,omitempty"` // 発行元の正規表現
	Products        []string `json:"products,omitempty"`  // 同定先 "vendor:product"
	Reject          bool     `json:"reject,omitempty"`    // true なら同定しない
	VersionFromName string   `json:"version_from_name,omitempty"`
	VersionStrip    string   `json:"version_strip,omitempty"` // 版の文字列から取り除く正規表現
	Note            string   `json:"note,omitempty"`
}

// Rules は同定の規則。データと一緒に配るので、exeを更新せずに直せる。
type Rules struct {
	PublisherAliases map[string][]string `json:"publisher_aliases"` // 発行元の正規形 → CPEベンダー
	Overrides        []Override          `json:"overrides"`
}

// Core は照合に使うデータ一式。
type Core struct {
	CVEs     []CVE
	Products []Product
	Rules    Rules
}
