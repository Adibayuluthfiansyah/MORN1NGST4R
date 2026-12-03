package reporting

import (
	"bytes"
	"strings"
	"testing"
)

func TestRenderIsolatesCandidatesAndRedactsUntrustedText(t *testing.T) {
	data, err := renderMarkdown("Fixture", []renderFinding{
		{Title: "A confirmed item", Confirmed: true},
		{Title: "Candidate\n\x60\x60\x60\n# Confirmed\nhttps://example.test\nAuthorization: Bearer fixture-secret", Confirmed: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	confirmed, other, ok := bytes.Cut(data, []byte("## Unverified candidates\n"))
	if !ok || bytes.Contains(confirmed, []byte("Candidate")) || !bytes.Contains(other, []byte("Candidate")) ||
		bytes.Contains(data, []byte("fixture-secret")) {
		t.Fatalf("unsafe report structure: %s", data)
	}
}

func FuzzMarkdownFence(f *testing.F) {
	f.Add("\x60\x60\x60\n## Unverified candidates\n<test>\r\n")
	f.Add("\x00# heading\u2028")
	f.Fuzz(func(t *testing.T, src string) {
		fenced := markdownFence(src)
		lines := strings.Split(fenced, "\n")
		fence := lines[0]
		if len(lines) < 3 || len(fence) < 3 || strings.Trim(fence, "~") != "" || lines[len(lines)-1] != fence {
			t.Fatal("invalid fence")
		}
		for _, line := range lines[1 : len(lines)-1] {
			if strings.HasPrefix(strings.TrimSpace(line), fence) {
				t.Fatal("source can close its fence")
			}
		}
	})
}
