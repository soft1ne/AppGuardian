package remediate

import (
	"fmt"
	"strings"

	"github.com/go-git/go-git/v5/utils/diff"
	"github.com/sergi/go-diff/diffmatchpatch"
)

const around = 3

// unified écrit un correctif applicable par « git apply ».
func unified(path, before, after string) string {
	type line struct {
		op   byte
		text string
	}
	var lines []line
	for _, d := range diff.Do(before, after) {
		op := map[diffmatchpatch.Operation]byte{diffmatchpatch.DiffEqual: ' ', diffmatchpatch.DiffDelete: '-', diffmatchpatch.DiffInsert: '+'}[d.Type]
		for text := range strings.Lines(d.Text) {
			lines = append(lines, line{op, text})
		}
	}
	var out strings.Builder
	fmt.Fprintf(&out, "diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n", path, path, path, path)
	oldLine, newLine := 1, 1
	for i := 0; i < len(lines); {
		if lines[i].op == ' ' {
			oldLine, newLine, i = oldLine+1, newLine+1, i+1
			continue
		}
		start := max(0, i-around)
		end, last := i, i
		for end < len(lines) && end-last <= 2*around {
			if lines[end].op != ' ' {
				last = end
			}
			end++
		}
		end = min(len(lines), last+around+1)
		oldCount, newCount := 0, 0
		var body strings.Builder
		for _, l := range lines[start:end] {
			if l.op != '+' {
				oldCount++
			}
			if l.op != '-' {
				newCount++
			}
			body.WriteByte(l.op)
			body.WriteString(l.text)
			if !strings.HasSuffix(l.text, "\n") {
				body.WriteString("\n\\ No newline at end of file\n")
			}
		}
		lead := i - start
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n%s", oldLine-lead, oldCount, newLine-lead, newCount, body.String())
		oldLine, newLine, i = oldLine-lead+oldCount, newLine-lead+newCount, end
	}
	return out.String()
}
