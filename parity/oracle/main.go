// Command oracle asks the reference core for the answer to every case, so that this core can be held to it.
//
//	go run . -write   writes the answers
//	go run .          fails when an answer in the repository is not the reference's
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"

	mihomolog "github.com/metacubex/mihomo/log"
)

const module = "github.com/metacubex/mihomo"

func main() {
	log.SetFlags(0)
	log.SetPrefix("oracle: ")
	root := flag.String("root", "../rules", "directory that holds cases/ and answers/")
	write := flag.Bool("write", false, "write the answers instead of comparing them")
	flag.Parse()

	mihomolog.SetLevel(mihomolog.SILENT)
	reference, err := reference()
	if err != nil {
		log.Fatal(err)
	}
	count, err := run(*root, reference, *write)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("oracle: %d rules, answers of %s\n", count, reference)
}

// reference names the version this program was really built with.
func reference() (string, error) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", errors.New("built without module information")
	}
	for _, dependency := range info.Deps {
		if dependency.Path == module {
			if dependency.Replace != nil {
				return "", fmt.Errorf("%s is replaced", module)
			}
			return module + " " + dependency.Version, nil
		}
	}
	return "", fmt.Errorf("%s is not linked", module)
}

// run answers every case file under root and returns how many rules it held.
func run(root, reference string, write bool) (int, error) {
	cases, err := filepath.Glob(filepath.Join(root, "cases", "*.json"))
	if err != nil {
		return 0, err
	}
	if len(cases) == 0 {
		return 0, fmt.Errorf("no cases under %s", root)
	}
	count, known := 0, map[string]bool{}
	var problems []error
	for _, path := range cases {
		name := filepath.Base(path)
		known[name] = true
		input, err := readCases(path)
		if err != nil {
			return 0, err
		}
		answers, err := answer(input, reference)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", path, err)
		}
		count += len(answers.Rules)
		text, err := encode(answers)
		if err != nil {
			return 0, err
		}
		target := filepath.Join(root, "answers", name)
		if write {
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return 0, err
			}
			if err := os.WriteFile(target, text, 0o644); err != nil {
				return 0, err
			}
			continue
		}
		have, err := os.ReadFile(target)
		if err != nil {
			problems = append(problems, err)
		} else if !bytes.Equal(have, text) {
			problems = append(problems, fmt.Errorf("%s is not what the reference answers", target))
		}
	}
	answers, err := filepath.Glob(filepath.Join(root, "answers", "*.json"))
	if err != nil {
		return 0, err
	}
	for _, path := range answers {
		if !known[filepath.Base(path)] {
			problems = append(problems, fmt.Errorf("%s answers no case", path))
		}
	}
	return count, errors.Join(problems...)
}

func encode(value any) ([]byte, error) {
	var text bytes.Buffer
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	err := encoder.Encode(value)
	return text.Bytes(), err
}
