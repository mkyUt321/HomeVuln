// HomeVuln は、このPCのソフトを調べて既知の脆弱性と照合し、レポートを作る。
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/term"

	"homevuln/internal/dataset"
	"homevuln/internal/feed"
	"homevuln/internal/match"
	"homevuln/internal/report"
)

// version はこのexeの版。
var version = "1.0.0"

type options struct {
	noAI, noOpen bool
	out          string
}

func main() {
	debug.SetGCPercent(50) // 照合データが大きいので、時間より使用メモリを抑える
	var o options
	flag.BoolVar(&o.noAI, "no-ai", false, "AIによる解説を使わない（質問もしない）")
	flag.BoolVar(&o.noOpen, "no-open", false, "レポートをブラウザで開かない")
	flag.StringVar(&o.out, "out", "", "レポートの保存先（既定はダウンロードフォルダ）")
	showVersion := flag.Bool("version", false, "版を表示する")
	flag.Parse()
	if *showVersion {
		fmt.Println("HomeVuln", version)
		return
	}

	ui := newConsole()
	code := 0
	if err := run(context.Background(), o, ui); err != nil {
		fmt.Printf("\n診断できませんでした: %v\n（脆弱性がないという意味ではありません）\n", err)
		code = 1
	}
	if ui.interactive { // ダブルクリックで開いた窓がすぐ閉じないようにする
		ui.ask("\n" + ui.closing + "Enter キーで閉じます ")
	}
	os.Exit(code)
}

type console struct {
	in          *bufio.Reader
	interactive bool
	secret      func(prompt string) (string, error) // 画面に表示しない入力
	flush       func()                              // たまった入力を捨てる
	closing     string                              // 終了前の案内に添える文
}

func newConsole() *console {
	stdin := os.Stdin.Fd()
	c := &console{in: bufio.NewReader(os.Stdin), interactive: term.IsTerminal(int(stdin))}
	c.secret = func(prompt string) (string, error) {
		if c.flush != nil { // 診断中に押された Enter を答えにしない
			c.flush()
		}
		fmt.Print(prompt)
		b, err := term.ReadPassword(int(stdin))
		fmt.Println()
		return string(b), err
	}
	if c.interactive {
		// 貼り付けに改行が含まれていた場合などに、次の質問へ勝手に答えないようにする
		c.flush = func() { _ = windows.FlushConsoleInputBuffer(windows.Handle(stdin)) }
	}
	return c
}

func (c *console) ask(prompt string) string {
	if c.flush != nil {
		c.flush()
	}
	fmt.Print(prompt)
	s, _ := c.in.ReadString('\n')
	return strings.TrimSpace(s)
}

func (c *console) yes(prompt string) bool {
	a := strings.ToLower(c.ask(prompt + " [y/N]: "))
	return a == "y" || a == "yes"
}

type data struct {
	client   *feed.Client
	manifest *dataset.Manifest
	core     *dataset.Core
	err      error
}

func load(ctx context.Context) data {
	var d data
	if d.client, d.err = newFeed(); d.err != nil {
		return d
	}
	if d.manifest, d.err = d.client.Manifest(ctx); d.err != nil {
		return d
	}
	d.core, d.err = d.client.Core(ctx, d.manifest)
	return d
}

func run(ctx context.Context, o options, ui *console) error {
	start := time.Now()
	fmt.Printf("HomeVuln %s: このPCのソフトの脆弱性を調べます\n", version)
	fmt.Println("調べた内容は、このPCの外には送りません（AIの解説を使う場合を除きます）。")

	fmt.Println("\n脆弱性データを取得し、インストール済みのソフトを調べています…")
	loaded := make(chan data, 1)
	go func() { loaded <- load(ctx) }()
	apps, err := scanApps()
	if err != nil {
		return err
	}
	d := <-loaded
	if d.err != nil {
		return d.err
	}

	matcher := match.NewMatcher(d.core)
	results := make([]match.Result, len(apps))
	for i, a := range apps {
		results[i] = matcher.Assess(a)
	}
	rep := report.New("HomeVuln "+version, time.Now(), d.manifest, results)
	for _, msg := range rep.Freshness.Messages {
		fmt.Println("注意:", msg)
	}
	s := rep.Summary
	fmt.Printf("\n診断が終わりました。影響があるソフトが %d 件見つかりました。\n", s.Affected)
	for _, it := range rep.Affected {
		kev := ""
		if it.KEVCount > 0 {
			kev = "【悪用確認済み】"
		}
		fmt.Printf("  ! %s%s\n      → %s\n", nameWithVersion(it.App.Name, it.Version), kev, it.Action)
	}
	fmt.Printf("（検出 %d 件、該当なし %d 件、確認できなかったソフト %d 件、%.1f秒）\n",
		s.Detected, s.NotAffected, s.Undetermined, time.Since(start).Seconds())
	return deliver(ctx, o, ui, d, rep)
}

// nameWithVersion は画面の一覧用。名前に版が含まれる場合は繰り返さない。
func nameWithVersion(name, version string) string {
	if strings.Contains(name, version) {
		return name
	}
	return name + " " + version
}

// deliver は、希望があればAIの解説を追加して、レポートを保存して開く。
func deliver(ctx context.Context, o options, ui *console, d data, rep *report.Report) error {
	if !o.noAI {
		addExplanations(ctx, ui, d, rep)
	}

	dir := o.out
	if dir == "" {
		var err error
		if dir, err = windows.KnownFolderPath(windows.FOLDERID_Downloads, 0); err != nil {
			return fmt.Errorf("ダウンロードフォルダが分かりません。-out で保存先を指定してください: %w", err)
		}
	}
	htmlPath, jsonPath, err := rep.Save(dir)
	if err != nil {
		return fmt.Errorf("レポートを保存できません: %w", err)
	}
	fmt.Printf("\nレポートを保存しました（このPCのソフト構成が含まれます）:\n  %s\n  %s\n", htmlPath, jsonPath)
	if !o.noOpen {
		if err := openFile(htmlPath); err != nil {
			fmt.Println("自動で開けませんでした。上のHTMLファイルを開いてください。")
		} else {
			ui.closing = "レポートをブラウザで開きました。"
		}
	}
	return nil
}

func openFile(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("open")
	return windows.ShellExecute(0, verb, p, nil, nil, windows.SW_SHOWNORMAL)
}
