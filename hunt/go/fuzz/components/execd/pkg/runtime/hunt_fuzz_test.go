//go:build linux

package runtime

// Hunt-only differential fuzz: a value exported in a real bash must come back
// unchanged through parseExportLine (this is how bash sessions carry env
// between runs). Needs /bin/bash; run inside a Linux container.

import (
	"os/exec"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzExportLineVsBash(f *testing.F) {
	f.Add("plain")
	f.Add("tab\there")
	f.Add("a\nb")
	f.Add(`back\slash "quote" $dollar`)
	f.Add("it's")
	f.Add("\x01ctl")
	f.Add("é ünïcode")
	f.Fuzz(func(t *testing.T, value string) {
		if strings.ContainsRune(value, 0) || len(value) > 512 || !utf8.ValidString(value) {
			return
		}
		cmd := exec.Command("/bin/bash", "-c", `export HUNT_V="$1"; export -p`, "bash", value)
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		out, err := cmd.Output()
		if err != nil {
			t.Skip(err)
		}
		lines := strings.Split(string(out), "\n")
		env := parseExportDump(lines)
		got, ok := env["HUNT_V"]
		if !ok {
			t.Fatalf("value %q lost; export -p printed %q", value, grepLine(string(out)))
		}
		if got != value {
			t.Fatalf("value %q came back as %q; export -p printed %q", value, got, grepLine(string(out)))
		}
	})
}

func grepLine(out string) string {
	i := strings.Index(out, "HUNT_V=")
	if i < 0 {
		return ""
	}
	end := strings.Index(out[i:], "\ndeclare -x ")
	if end < 0 {
		return out[i:]
	}
	return out[i : i+end]
}
