package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/dns"
	// It holds a function that reading a profile calls.
	_ "github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/rules/provider"
)

// ConfigCases is one file of profiles that are not only read: everything they name is made.
type ConfigCases struct {
	Data
	// Names and Addresses are tried on every filter of a profile.
	Names     []string          `json:"names"`
	Addresses []string          `json:"addresses"`
	Profiles  map[string]string `json:"profiles"`
}

// ConfigAnswers is what the reference makes of them.
type ConfigAnswers struct {
	Reference string            `json:"reference"`
	Files     map[string][]byte `json:"files,omitempty"`
	// Usual is what comes out of an empty profile. The others only have the parts that differ from it.
	Usual    map[string]any          `json:"usual"`
	Profiles map[string]ConfigAnswer `json:"profiles"`
}

// ConfigAnswer is either what a profile is refused with, or what came out.
type ConfigAnswer struct {
	Error string `json:"error,omitempty"`
	// Errors holds all that a profile is refused with where chance picks one: Go goes through a map in any order.
	Errors []string       `json:"one-of-errors,omitempty"`
	Parts  map[string]any `json:"parts,omitempty"`
}

// ConfigParts tells what was made of a profile.
type ConfigParts struct {
	Proxies       map[string]string   `json:"proxies,omitempty"`
	Groups        map[string]any      `json:"groups,omitempty"`
	Providers     map[string]any      `json:"providers,omitempty"`
	Listeners     map[string]string   `json:"listeners,omitempty"`
	RuleProviders map[string]string   `json:"rule-providers,omitempty"`
	Rules         []string            `json:"rules,omitempty"`
	SubRules      map[string][]string `json:"sub-rules,omitempty"`
	Hosts         map[string]any      `json:"hosts,omitempty"`
	Users         []string            `json:"users,omitempty"`
	Tun           []string            `json:"tun-addresses,omitempty"`
	DNS           *DNSAnswer          `json:"dns,omitempty"`
	Sniffer       *SnifferAnswer      `json:"sniffer,omitempty"`
}

// DNSAnswer tells what was made of `dns`.
type DNSAnswer struct {
	NameServer        []string   `json:"nameserver,omitempty"`
	Fallback          []string   `json:"fallback,omitempty"`
	Default           []string   `json:"default-nameserver,omitempty"`
	ProxyServer       []string   `json:"proxy-server-nameserver,omitempty"`
	Direct            []string   `json:"direct-nameserver,omitempty"`
	Policy            []DNSRule  `json:"nameserver-policy,omitempty"`
	ProxyServerPolicy []DNSRule  `json:"proxy-server-nameserver-policy,omitempty"`
	FakeIPRanges      []string   `json:"fake-ip-ranges,omitempty"`
	RealIP            []string   `json:"real-ip,omitempty"`
	FallbackNames     [][]string `json:"fallback-names,omitempty"`
	FallbackAddresses [][]string `json:"fallback-addresses,omitempty"`
}

// DNSRule is one line of a policy: a pattern, or the names a list matches.
type DNSRule struct {
	Pattern string   `json:"pattern,omitempty"`
	Names   []string `json:"names,omitempty"`
	Servers []string `json:"servers"`
}

// SnifferAnswer tells what was made of `sniffer`.
type SnifferAnswer struct {
	Sniffers map[string]string `json:"sniffers,omitempty"`
	Force    [][]string        `json:"force-domain,omitempty"`
	Skip     [][]string        `json:"skip-domain,omitempty"`
	SkipFrom [][]string        `json:"skip-src-address,omitempty"`
	SkipTo   [][]string        `json:"skip-dst-address,omitempty"`
}

func answerConfigs(cases *ConfigCases, reference string) (*ConfigAnswers, error) {
	// Whether this machine has an address of IPv6 is not to matter.
	if err := os.Setenv("SKIP_SYSTEM_IPV6_CHECK", "true"); err != nil {
		return nil, err
	}
	home, err := os.MkdirTemp("", "oracle")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(home)
	files, err := cases.Data.install(home)
	if err != nil {
		return nil, err
	}
	C.SetConfig(filepath.Join(home, "config.yaml"))
	addresses := make([]netip.Addr, len(cases.Addresses))
	for index, text := range cases.Addresses {
		if addresses[index], err = netip.ParseAddr(text); err != nil {
			return nil, err
		}
	}
	answers := &ConfigAnswers{Reference: reference, Files: files, Profiles: map[string]ConfigAnswer{}}
	before := geodata.GeodataMode()
	defer geodata.SetGeodataMode(before)
	geodata.SetGeodataMode(cases.GeoIP != nil)
	if answers.Usual, err = usualParts(cases.Names, addresses); err != nil {
		return nil, err
	}
	for _, name := range sortedKeys(cases.Profiles) {
		answer, err := answerConfig(cases.Profiles[name], cases.Names, addresses)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for index, text := range answer.Errors {
			answer.Errors[index] = strings.ReplaceAll(text, home, "$HOME")
		}
		if len(answer.Errors) == 1 {
			answer.Error, answer.Errors = answer.Errors[0], nil
		}
		for part, usual := range answers.Usual {
			if answer.Parts == nil {
				break
			} else if held, ok := answer.Parts[part]; !ok {
				answer.Parts[part] = nil
			} else if reflect.DeepEqual(held, usual) {
				delete(answer.Parts, part)
			}
		}
		answers.Profiles[name] = answer
	}
	return answers, nil
}

// answerConfig asks more than once. Which error comes first may be up to chance, but nothing else.
func answerConfig(profile string, names []string, addresses []netip.Addr) (ConfigAnswer, error) {
	errs, parts := map[string]bool{}, map[string]any(nil)
	// A small map starts at one of eight places. So often none of them is left out, not once in a million runs.
	for try := range 400 {
		if try == 120 && len(errs) < 2 {
			break
		}
		read, err := parseConfig(profile)
		if err != nil {
			errs[err.Error()] = true
			continue
		}
		if try == 4 {
			break
		}
		// Filters ask it for rule sets.
		provider.SetTunnel(tunnel(read.RuleProviders))
		again, err := configParts(read, names, addresses)
		if err != nil {
			return ConfigAnswer{}, err
		}
		if parts != nil && !reflect.DeepEqual(parts, again) {
			return ConfigAnswer{}, errChance
		}
		parts = again
	}
	if parts != nil && len(errs) > 0 {
		return ConfigAnswer{}, errChance
	}
	return ConfigAnswer{Errors: sortedKeys(errs), Parts: parts}, nil
}

var errChance = errors.New("chance decides what comes out")

func usualParts(names []string, addresses []netip.Addr) (map[string]any, error) {
	read, err := parseConfig("")
	if err != nil {
		return nil, err
	}
	return configParts(read, names, addresses)
}

func parseConfig(profile string) (read *config.Config, err error) {
	defer func() {
		if why := recover(); why != nil {
			err = fmt.Errorf("the reference crashes: %v", why)
		}
	}()
	return config.Parse([]byte(profile))
}

func configParts(read *config.Config, names []string, addresses []netip.Addr) (map[string]any, error) {
	parts := &ConfigParts{
		Proxies:       map[string]string{},
		Groups:        map[string]any{},
		Providers:     map[string]any{},
		Listeners:     map[string]string{},
		RuleProviders: map[string]string{},
		SubRules:      map[string][]string{},
		Hosts:         map[string]any{},
	}
	for name, proxy := range read.Proxies {
		group, isGroup := proxy.Adapter().(outboundgroup.ProxyGroup)
		if !isGroup {
			parts.Proxies[name] = proxy.Type().String()
			continue
		}
		text, err := json.Marshal(group)
		if err != nil {
			return nil, err
		}
		fields := map[string]any{}
		if err := json.Unmarshal(text, &fields); err != nil {
			return nil, err
		}
		// Which one is in use depends on tests that nobody ran.
		delete(fields, "now")
		parts.Groups[name] = clean(fields)
	}
	for name, source := range read.Providers {
		if source.VehicleType() == P.Compatible {
			// It stands for the members a group names, or for all proxies.
			continue
		}
		parts.Providers[name] = map[string]any{
			"from": source.VehicleType().String(), "test-url": source.HealthCheckURL(), "proxies": source.Count(),
		}
	}
	for name, source := range read.RuleProviders {
		parts.RuleProviders[name] = source.VehicleType().String() + "," + source.Behavior().String()
	}
	for name, listener := range read.Listeners {
		parts.Listeners[name] = listener.RawAddress()
	}
	parts.Rules = ruleLines(read.Rules)
	for name, rules := range read.SubRules {
		parts.SubRules[name] = ruleLines(rules)
	}
	for _, name := range names {
		if node := read.Hosts.Search(name); node != nil {
			value := node.Data()
			if value.IsDomain {
				parts.Hosts[name] = value.Domain
			} else {
				parts.Hosts[name] = texts(value.IPs)
			}
		}
	}
	for _, user := range read.Users {
		parts.Users = append(parts.Users, user.User+" "+user.Pass)
	}
	parts.Tun = append(texts(read.General.Tun.Inet4Address), texts(read.General.Tun.Inet6Address)...)
	parts.DNS = dnsAnswer(read.DNS, names, addresses)
	parts.Sniffer = &SnifferAnswer{
		Sniffers: map[string]string{},
		Force:    matchedNames(read.Sniffer.ForceDomain, names),
		Skip:     matchedNames(read.Sniffer.SkipDomain, names),
		SkipFrom: matchedAddresses(read.Sniffer.SkipSrcAddress, addresses),
		SkipTo:   matchedAddresses(read.Sniffer.SkipDstAddress, addresses),
	}
	for kind, sniffer := range read.Sniffer.Sniffers {
		parts.Sniffer.Sniffers[kind.String()] = fmt.Sprintf("%s override %t", sniffer.Ports, sniffer.OverrideDest)
	}
	text, err := json.Marshal(parts)
	if err != nil {
		return nil, err
	}
	fields := map[string]any{}
	err = json.Unmarshal(text, &fields)
	return fields, err
}

func dnsAnswer(read *config.DNS, names []string, addresses []netip.Addr) *DNSAnswer {
	answer := &DNSAnswer{
		NameServer:        serverLines(read.NameServer),
		Fallback:          serverLines(read.Fallback),
		Default:           serverLines(read.DefaultNameserver),
		ProxyServer:       serverLines(read.ProxyServerNameserver),
		Direct:            serverLines(read.DirectNameServer),
		Policy:            policyLines(read.NameServerPolicy, names),
		ProxyServerPolicy: policyLines(read.ProxyServerPolicy, names),
		FallbackNames:     matchedNames(read.FallbackDomainFilter, names),
		FallbackAddresses: matchedAddresses(read.FallbackIPFilter, addresses),
	}
	for _, prefix := range []netip.Prefix{read.FakeIPRange, read.FakeIPRange6} {
		if prefix.IsValid() {
			answer.FakeIPRanges = append(answer.FakeIPRanges, prefix.String())
		}
	}
	if read.FakeIPSkipper != nil {
		for _, name := range names {
			if read.FakeIPSkipper.ShouldSkipped(name) {
				answer.RealIP = append(answer.RealIP, name)
			}
		}
	}
	return answer
}

func ruleLines(rules []C.Rule) []string {
	var lines []string
	for _, rule := range rules {
		lines = append(lines, rule.RuleType().String()+","+rule.Payload()+","+rule.Adapter())
	}
	return lines
}

func serverLines(servers []dns.NameServer) []string {
	var lines []string
	for _, server := range servers {
		line := server.Net + " " + server.Addr + " via " + server.ProxyName
		for _, key := range sortedKeys(server.Params) {
			line += " " + key + "=" + server.Params[key]
		}
		if server.PreferH3 {
			line += " h3"
		}
		lines = append(lines, line)
	}
	return lines
}

func policyLines(policy []dns.Policy, names []string) []DNSRule {
	var lines []DNSRule
	for _, rule := range policy {
		line := DNSRule{Pattern: rule.Domain, Servers: serverLines(rule.NameServers)}
		if rule.Matcher != nil {
			line.Names = matchedNames([]C.DomainMatcher{rule.Matcher}, names)[0]
		}
		lines = append(lines, line)
	}
	return lines
}

func matchedNames(matchers []C.DomainMatcher, names []string) [][]string {
	var all [][]string
	for _, matcher := range matchers {
		matched := []string{}
		for _, name := range names {
			if matcher.MatchDomain(name) {
				matched = append(matched, name)
			}
		}
		all = append(all, matched)
	}
	return all
}

func matchedAddresses(matchers []C.IpMatcher, addresses []netip.Addr) [][]string {
	var all [][]string
	for _, matcher := range matchers {
		matched := []string{}
		for _, address := range addresses {
			if matcher.MatchIp(address) {
				matched = append(matched, address.String())
			}
		}
		all = append(all, matched)
	}
	return all
}

func texts[T fmt.Stringer](values []T) []string {
	var all []string
	for _, value := range values {
		all = append(all, value.String())
	}
	return all
}
