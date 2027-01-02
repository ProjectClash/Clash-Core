package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/hub/executor"
	mihomolog "github.com/metacubex/mihomo/log"
	T "github.com/metacubex/mihomo/tunnel"
)

// ProviderCases are profiles whose providers have files.
type ProviderCases struct {
	Profiles map[string]*ProviderCase `json:"profiles"`
}

// ProviderCase is a profile, in which $server stands for the address of a web server, and $login for a name and a password, and
// what there is for it.
type ProviderCase struct {
	// Profile is what goes before and after the rest, which is the same for all.
	Profile string `json:"profile"`
	// Home holds the files that are there when the core starts.
	Home map[string]string `json:"home,omitempty"`
	// Pages are the answers of the server by path and query. Each is the status, and behind it the fields, one a line, an empty
	// line, and the body. The last answer to a path is given again. What is not there is 404.
	Pages map[string][]string `json:"pages,omitempty"`
	// Renews says how often all providers are told to look for newer files after the start.
	Renews int `json:"renews,omitempty"`
}

// ProviderAnswers are what the reference makes of them.
type ProviderAnswers struct {
	Profiles map[string]*ProviderAnswer `json:"profiles"`
}

// ProviderAnswer is what there is in the end.
type ProviderAnswer struct {
	// Groups are the members of each group, in order.
	Groups map[string][]string `json:"groups"`
	// Rules is how many entries each rule set has.
	Rules map[string]int `json:"rules"`
	// Files are those in the folder of the core.
	Files map[string]string `json:"files"`
	// Asked are the requests, sorted, with the fields that the server saw.
	Asked []string `json:"asked"`
}

func answerProviderFile(path string, reference string) (any, int, error) {
	cases := ProviderCases{}
	if err := readCases(path, &cases); err != nil {
		return nil, 0, err
	}
	root, err := os.MkdirTemp("", "providers")
	if err != nil {
		return nil, 0, err
	}
	defer os.RemoveAll(root)
	answers := ProviderAnswers{Profiles: map[string]*ProviderAnswer{}}
	for name, one := range cases.Profiles {
		home := filepath.Join(root, strings.ReplaceAll(name, "/", "-"))
		answer, err := answerProviders(one, home)
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", name, err)
		}
		answers.Profiles[name] = answer
	}
	return &answers, len(cases.Profiles), nil
}

func fillProvider(text string, address string) string {
	return strings.NewReplacer("$server", address, "$login", "me:pw").Replace(text)
}

func answerProviders(one *ProviderCase, home string) (*ProviderAnswer, error) {
	answer := &ProviderAnswer{Groups: map[string][]string{}, Rules: map[string]int{}, Files: map[string]string{}, Asked: []string{}}
	if err := os.MkdirAll(home, 0o755); err != nil {
		return nil, err
	}
	for name, text := range one.Home {
		path := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			return nil, err
		}
	}
	var lock sync.Mutex
	turns := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lock.Lock()
		place := r.URL.RequestURI()
		lines := []string{r.Method + " " + place}
		for name, values := range r.Header {
			for _, value := range values {
				value = strings.ReplaceAll(value, r.Host, "$server")
				lines = append(lines, name+": "+strings.ReplaceAll(value, C.Version, "$version"))
			}
		}
		slices.Sort(lines[1:])
		answer.Asked = append(answer.Asked, strings.Join(lines, "\n"))
		turn := turns[place]
		turns[place]++
		lock.Unlock()
		pages := one.Pages[place]
		if len(pages) == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		head, body, _ := strings.Cut(pages[min(turn, len(pages)-1)], "\n\n")
		status := 0
		for index, line := range strings.Split(head, "\n") {
			if index == 0 {
				_, _ = fmt.Sscan(line, &status)
			} else if name, value, ok := strings.Cut(line, ": "); ok {
				w.Header().Set(name, strings.ReplaceAll(value, "$server", r.Host))
			}
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "http://")
	C.SetHomeDir(home)
	parsed, err := config.Parse([]byte(fillProvider(one.Profile, address)))
	if err != nil {
		return nil, err
	}
	// It waits for all files.
	executor.ApplyConfig(parsed, true)
	for range one.Renews {
		for _, provider := range T.Providers() {
			if provider.VehicleType() != P.Compatible {
				_ = provider.Update()
			}
		}
		for _, provider := range T.RuleProviders() {
			_ = provider.Update()
		}
	}
	for name, proxy := range T.Proxies() {
		if group, ok := proxy.(*adapter.Proxy).ProxyAdapter.(outboundgroup.ProxyGroup); ok && name != "GLOBAL" {
			answer.Groups[name] = []string{}
			for _, member := range group.Proxies() {
				answer.Groups[name] = append(answer.Groups[name], member.Name())
			}
		}
	}
	for name, provider := range T.RuleProviders() {
		answer.Rules[name] = provider.Count()
	}
	lock.Lock()
	defer lock.Unlock()
	slices.Sort(answer.Asked)
	err = filepath.WalkDir(home, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() || entry.Name() == "cache.db" {
			return err
		}
		text, err := os.ReadFile(path)
		name, _ := filepath.Rel(home, path)
		answer.Files[strings.ReplaceAll(name, filepath.Base(path), nameOf(one, address, path))] = string(text)
		return err
	})
	return answer, err
}

// The address of the server is another one each time, and so is the name of a file that has its digest. It is shown with what
// the digest is of.
func nameOf(one *ProviderCase, address string, path string) string {
	base := filepath.Base(path)
	for _, word := range strings.FieldsFunc(one.Profile, func(r rune) bool { return strings.ContainsRune("'\" ,{}", r) }) {
		url := fillProvider(word, address)
		if filepath.Base(C.Path.GetPathByHash("any", url)) == base {
			return "digest of " + word
		}
	}
	return base
}

// The answers are written with PARITY_WRITE=1.
func TestProviders(t *testing.T) {
	mihomolog.SetLevel(mihomolog.SILENT)
	root := filepath.Join("..", "providers")
	answer := func(path string) (any, int, error) { return answerProviderFile(path, "") }
	count, err := run(root, os.Getenv("PARITY_WRITE") != "", answer)
	if err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("no cases")
	}
}
