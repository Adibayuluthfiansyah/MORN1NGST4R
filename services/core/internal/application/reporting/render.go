package reporting

import (
	"bytes"
	"strings"
	"text/template"
	"unicode"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/evidence"
)

type renderFinding struct {
	Title, Class, Parameter, Description, EvidenceReferences string
	Confirmed                                                bool
}

type renderData struct {
	Title                 string
	Confirmed, Candidates []renderFinding
}

var markdown = template.Must(template.New("report").Funcs(template.FuncMap{"fence": markdownFence}).Parse(
	"# Assessment report\n\n{{fence .Title}}\n\n## Confirmed\n{{template \"items\" .Confirmed}}\n## Unverified candidates\n{{template \"items\" .Candidates}}" +
		"{{define \"items\"}}{{range .}}\n### Finding\n\n{{fence .Title}}\n\n{{fence .Class}}\n{{if .Parameter}}\n{{fence .Parameter}}\n{{end}}{{if .Description}}\n{{fence .Description}}\n{{end}}{{if .EvidenceReferences}}\nEvidence references\n\n{{fence .EvidenceReferences}}\n{{end}}{{else}}\nNo findings included.\n{{end}}{{end}}"))

func markdownFence(src string) string {
	src = strings.ReplaceAll(src, "\r\n", "\n")
	src = strings.Map(func(r rune) rune {
		switch r {
		case '\r', '\u2028', '\u2029', '\u0085':
			return '\n'
		case '\n', '\t':
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, src)
	redacted, _ := evidence.Redact([]byte(src))
	src = string(redacted)
	longest, run := 2, 0
	for _, c := range src {
		if c == '~' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("~", longest+1)
	return fence + "\n" + src + "\n" + fence
}

func renderMarkdown(title string, findings []renderFinding) ([]byte, error) {
	model := renderData{Title: title}
	for _, f := range findings {
		if f.Confirmed {
			model.Confirmed = append(model.Confirmed, f)
		} else {
			model.Candidates = append(model.Candidates, f)
		}
	}
	var output bytes.Buffer
	err := markdown.Execute(&output, model)
	return output.Bytes(), err
}
