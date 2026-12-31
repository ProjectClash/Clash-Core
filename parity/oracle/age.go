package main

import (
	"fmt"
	"strings"

	"github.com/metacubex/mihomo/component/age"
)

// AgeCases is one file of encrypted files.
type AgeCases struct {
	Files map[string]AgeFile `json:"files"`
}

// AgeFile is a file, and the keys to open it with. Each key is parted: nothing in this repository may look like one, not
// even what is made up. Each of them may hold several lines.
type AgeFile struct {
	Keys [][]string `json:"keys"`
	// Text is the file, given line by line or as a whole.
	Text []string `json:"text"`
}

// AgeAnswers is what the reference reads.
type AgeAnswers struct {
	Reference string               `json:"reference"`
	Files     map[string]AgeAnswer `json:"files"`
}

// AgeAnswer is why a key cannot be read, why the file cannot be opened, or what is in it.
type AgeAnswer struct {
	Key   string `json:"key,omitempty"`
	Error string `json:"error,omitempty"`
	// Text is told short if it is long.
	Text string `json:"text,omitempty"`
}

func answerAge(cases *AgeCases, reference string) *AgeAnswers {
	answers := &AgeAnswers{Reference: reference, Files: map[string]AgeAnswer{}}
	for name, file := range cases.Files {
		keys := make([]string, len(file.Keys))
		for index, parts := range file.Keys {
			keys[index] = strings.Join(parts, "")
		}
		if err := age.VeritySecretKeys(keys...); err != nil {
			answers.Files[name] = AgeAnswer{Key: err.Error()}
			continue
		}
		text, err := age.DecryptBytes([]byte(strings.Join(file.Text, "\n")), keys...)
		switch {
		case err != nil:
			answers.Files[name] = AgeAnswer{Error: err.Error()}
		case len(text) > 100:
			answers.Files[name] = AgeAnswer{Text: fmt.Sprintf("%d bytes from %q to %q", len(text), text[:5], text[len(text)-5:])}
		default:
			answers.Files[name] = AgeAnswer{Text: string(text)}
		}
	}
	return answers
}
