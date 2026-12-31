package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/convert"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"go.yaml.in/yaml/v3"
)

// LinkCases is one file of subscriptions.
type LinkCases struct {
	// Links are read on their own, to compare what each of them says.
	Links map[string]Subscription `json:"links"`
	// Files are read by a provider.
	Files map[string]ProviderFile `json:"files"`
}

// ProviderFile is a provider and its file.
type ProviderFile struct {
	// Provider holds its fields but for `type` and `path`, as YAML.
	Provider string `json:"provider"`
	// Text is the file, unless it is given as links.
	Text  string        `json:"text"`
	Links *Subscription `json:"links"`
}

// Subscription holds links, one a line. Each is parted at `://`: nothing in this repository may look like a link that
// somebody uses, not even what is made up.
type Subscription struct {
	Lines [][]string `json:"lines"`
	// Base64 tells whether the whole is written in it: `padded` or `raw`.
	Base64 string `json:"base64"`
}

func (subscription *Subscription) text() []byte {
	lines := make([]string, len(subscription.Lines))
	for index, parts := range subscription.Lines {
		lines[index] = strings.Join(parts, "://")
	}
	text := []byte(strings.Join(lines, "\n"))
	switch subscription.Base64 {
	case "padded":
		return []byte(base64.StdEncoding.EncodeToString(text))
	case "raw":
		return []byte(base64.RawStdEncoding.EncodeToString(text))
	default:
		return text
	}
}

// LinkAnswers is what the reference reads.
type LinkAnswers struct {
	Reference string                `json:"reference"`
	Links     map[string]LinkAnswer `json:"links,omitempty"`
	Files     map[string]FileAnswer `json:"files,omitempty"`
}

// LinkAnswer is why nothing could be read, or the proxies as a profile would have them.
type LinkAnswer struct {
	Error   string `json:"error,omitempty"`
	Proxies []any  `json:"proxies,omitempty"`
}

// FileAnswer is why a provider refuses its file, or its proxies.
type FileAnswer struct {
	Error   string   `json:"error,omitempty"`
	Proxies []string `json:"proxies,omitempty"`
}

func answerLinks(cases *LinkCases, reference string) (*LinkAnswers, error) {
	answers := &LinkAnswers{
		Reference: reference, Links: map[string]LinkAnswer{}, Files: map[string]FileAnswer{},
	}
	for _, name := range sortedKeys(cases.Links) {
		subscription := cases.Links[name]
		proxies, err := convert.ConvertsV2Ray(subscription.text())
		if err != nil {
			answers.Links[name] = LinkAnswer{Error: err.Error()}
			continue
		}
		text, err := json.Marshal(proxies)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		answer := LinkAnswer{}
		if err := json.Unmarshal(text, &answer.Proxies); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		hideBrowser(answer.Proxies)
		answers.Links[name] = answer
	}
	home, err := os.MkdirTemp("", "oracle")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(home)
	C.SetHomeDir(home)
	for index, name := range sortedKeys(cases.Files) {
		held := cases.Files[name]
		fields := map[string]any{}
		if err := yaml.Unmarshal([]byte(held.Provider), &fields); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		fields["type"], fields["path"] = "file", fmt.Sprintf("%d.txt", index)
		text := []byte(held.Text)
		if held.Links != nil {
			text = held.Links.text()
		}
		if err := os.WriteFile(filepath.Join(home, fmt.Sprintf("%d.txt", index)), text, 0o600); err != nil {
			return nil, err
		}
		answers.Files[name] = readProvider(fields)
	}
	return answers, nil
}

func readProvider(fields map[string]any) (answer FileAnswer) {
	defer func() {
		if why := recover(); why != nil {
			answer = FileAnswer{Error: fmt.Sprintf("the reference crashes: %v", why)}
		}
	}()
	made, err := provider.ParseProxyProvider("test", fields, nil)
	if err == nil {
		if closer, ok := made.(io.Closer); ok {
			defer closer.Close()
		}
		err = made.Initial()
	}
	if err != nil {
		return FileAnswer{Error: err.Error()}
	}
	return FileAnswer{Proxies: proxyLines(made)}
}

// proxyLines tells what can be seen of the proxies of a provider.
func proxyLines(provider P.ProxyProvider) []string {
	var lines []string
	for _, proxy := range provider.Proxies() {
		info := proxy.ProxyInfo()
		lines = append(lines, fmt.Sprintf(
			"%s: %s tfo %t mptcp %t mark %d interface %q dialer %q",
			proxy.Name(), proxy.Type(), info.TFO, info.MPTCP, info.RoutingMark, info.Interface, info.DialerProxy,
		))
	}
	return lines
}

// hideBrowser puts one word in the place of the browser that the reference picks by chance.
func hideBrowser(value any) {
	switch value := value.(type) {
	case []any:
		for _, item := range value {
			hideBrowser(item)
		}
	case map[string]any:
		for key, item := range value {
			if text, ok := item.(string); ok && key == "User-Agent" && strings.HasPrefix(text, "Mozilla/") {
				value[key] = "a browser"
			} else {
				hideBrowser(item)
			}
		}
	}
}
