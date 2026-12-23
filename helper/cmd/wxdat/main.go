package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"wxdat-helper/internal/wxgf"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "Usage: wxdat <out_dir> <input.wxgf> [more.wxgf ...]")
		os.Exit(2)
	}
	outDir := os.Args[1]
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	okCount := 0
	failures := []string{}
	for _, in := range os.Args[2:] {
		data, err := os.ReadFile(in)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read %s: %v\n", in, err)
			failures = append(failures, in)
			continue
		}
		img, ext, err := wxgf.Wxam2pic(data)
		if err != nil {
			fmt.Fprintf(os.Stderr, "wxgf decode %s: %v\n", in, err)
			failures = append(failures, in)
			continue
		}
		base := strings.TrimSuffix(filepath.Base(in), filepath.Ext(in))
		outPath := filepath.Join(outDir, base+"."+ext)
		if err := os.WriteFile(outPath, img, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", outPath, err)
			failures = append(failures, in)
			continue
		}
		okCount++
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": okCount, "failed": len(failures), "failed_files": failures})
	if okCount == 0 && len(failures) > 0 {
		os.Exit(1)
	}
}
