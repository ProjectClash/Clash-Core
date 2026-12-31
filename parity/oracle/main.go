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
	"strings"

	mihomolog "github.com/metacubex/mihomo/log"
)

const module = "github.com/metacubex/mihomo"

func main() {
	log.SetFlags(0)
	log.SetPrefix("oracle: ")
	root := flag.String("root", "..", "directory that holds rules/, profiles/, configs/, options/, links/, expressions/, age/, records/, downloads/ and traffic/, each with cases/ and answers/")
	write := flag.Bool("write", false, "write the answers instead of comparing them")
	load := flag.String("load", "", "read a profile with this home folder, and do nothing else")
	serve := flag.String("serve", "", "run the reference with this home folder, and do nothing else")
	flag.Parse()

	mihomolog.SetLevel(mihomolog.SILENT)
	if *load != "" {
		if err := loadProfile(*load); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *serve != "" {
		if err := serveProfile(*serve); err != nil {
			log.Fatal(err)
		}
		return
	}
	reference, err := reference()
	if err != nil {
		log.Fatal(err)
	}
	rules, rulesErr := run(filepath.Join(*root, "rules"), *write, func(path string) (any, int, error) {
		return answerRuleFile(path, reference)
	})
	profiles, profilesErr := run(filepath.Join(*root, "profiles"), *write, func(path string) (any, int, error) {
		return answerProfileFile(path, reference)
	})
	configs, configsErr := run(filepath.Join(*root, "configs"), *write, func(path string) (any, int, error) {
		return answerConfigFile(path, reference)
	})
	options, optionsErr := run(filepath.Join(*root, "options"), *write, func(path string) (any, int, error) {
		return answerOptionFile(path, reference)
	})
	links, linksErr := run(filepath.Join(*root, "links"), *write, func(path string) (any, int, error) {
		cases := &LinkCases{}
		if err := readCases(path, cases); err != nil {
			return nil, 0, err
		}
		answers, err := answerLinks(cases, reference)
		return answers, len(cases.Links) + len(cases.Files), err
	})
	expressions, expressionsErr := run(filepath.Join(*root, "expressions"), *write, func(path string) (any, int, error) {
		cases := &ExpressionCases{}
		if err := readCases(path, cases); err != nil {
			return nil, 0, err
		}
		answers, err := answerExpressions(cases, reference)
		return answers, len(cases.Expressions), err
	})
	encrypted, encryptedErr := run(filepath.Join(*root, "age"), *write, func(path string) (any, int, error) {
		cases := &AgeCases{}
		if err := readCases(path, cases); err != nil {
			return nil, 0, err
		}
		return answerAge(cases, reference), len(cases.Files), nil
	})
	records, recordsErr := run(filepath.Join(*root, "records"), *write, func(path string) (any, int, error) {
		cases := &RecordCases{}
		if err := readCases(path, cases); err != nil {
			return nil, 0, err
		}
		answers, err := answerRecords(cases, reference)
		return answers, len(cases.Records), err
	})
	downloads, downloadsErr := run(filepath.Join(*root, "downloads"), *write, func(path string) (any, int, error) {
		cases := &DownloadCases{}
		if err := readCases(path, cases); err != nil {
			return nil, 0, err
		}
		answers, err := answerDownloads(cases, reference)
		return answers, len(cases.Profiles), err
	})
	traffic, trafficErr := run(filepath.Join(*root, "traffic"), *write, func(path string) (any, int, error) {
		cases := &TrafficCases{}
		if err := readCases(path, cases); err != nil {
			return nil, 0, err
		}
		answers, err := answerTraffic(cases, reference)
		return answers, len(cases.Cases), err
	})
	if err := errors.Join(
		rulesErr, profilesErr, configsErr, optionsErr, linksErr, expressionsErr, encryptedErr, recordsErr, downloadsErr, trafficErr,
	); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("oracle: %d rules, %d profiles, %d proxies and listeners, %d subscriptions, %d expressions, %d encrypted files, %d records, %d downloads, %d scripts, answers of %s\n",
		rules, profiles+configs, options, links, expressions, encrypted, records, downloads, traffic, reference)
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

func answerRuleFile(path, reference string) (any, int, error) {
	cases := &Cases{}
	if err := readCases(path, cases); err != nil {
		return nil, 0, err
	}
	answers, err := answer(cases, reference)
	return answers, len(cases.Rules), err
}

func answerProfileFile(path, reference string) (any, int, error) {
	cases := &ProfileCases{}
	if err := readCases(path, cases); err != nil {
		return nil, 0, err
	}
	answers, err := answerProfiles(cases, reference)
	return answers, len(cases.Profiles), err
}

func answerOptionFile(path, reference string) (any, int, error) {
	cases := &OptionCases{}
	if err := readCases(path, cases); err != nil {
		return nil, 0, err
	}
	makers, tag := proxyOptions, "proxy"
	if strings.HasSuffix(path, "listeners.json") {
		makers, tag = listenerOptions, "inbound"
	}
	answers, err := answerOptions(cases, reference, makers, tag)
	return answers, len(cases.Options), err
}

func answerConfigFile(path, reference string) (any, int, error) {
	cases := &ConfigCases{}
	if err := readCases(path, cases); err != nil {
		return nil, 0, err
	}
	answers, err := answerConfigs(cases, reference)
	return answers, len(cases.Profiles), err
}

// run answers every case file under root and returns how many cases they held.
func run(root string, write bool, answer func(path string) (any, int, error)) (int, error) {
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
		answers, held, err := answer(path)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", path, err)
		}
		count += held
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
