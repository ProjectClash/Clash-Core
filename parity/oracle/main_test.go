package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The comparison is only worth something if a wrong answer fails it.
func TestAWrongAnswerIsNoticed(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ruleFile := func(path string) (any, int, error) { return answerRuleFile(path, "test") }
	check := func(want string) {
		t.Helper()
		_, err := run(root, false, ruleFile)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("got %v, want %q", err, want)
		}
	}

	write("cases/a.json", `{"connections": {"web": {"network": "tcp", "host": "example.com"}}, "rules": ["DOMAIN,example.com,A"]}`)
	write("answers/.keep", "")
	check("no such file")
	if count, err := run(root, true, ruleFile); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	check("")

	path := filepath.Join(root, "answers/a.json")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(text), `"web": "A"`) {
		t.Fatalf("the rule did not match: %s", text)
	}
	write("answers/a.json", strings.Replace(string(text), `"web": "A"`, `"web": "B"`, 1))
	check("is not what the reference answers")

	write("answers/a.json", string(text))
	write("answers/b.json", "{}")
	check("answers no case")
}

func TestAMisspeltFieldIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.json")
	if err := os.WriteFile(path, []byte(`{"connections": {"web": {"hsot": "example.com"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := readCases(path, &Cases{}); err == nil {
		t.Fatal("accepted")
	}
}
