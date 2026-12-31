package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/rules"
	"github.com/metacubex/mihomo/rules/common"
)

// Cases is one file of input: every rule is tried on every connection.
type Cases struct {
	Data
	RuleSets    map[string]RuleSet    `json:"rule-sets"`
	Connections map[string]Connection `json:"connections"`
	SubRules    map[string][]string   `json:"sub-rules"`
	Rules       []string              `json:"rules"`
}

// Connection is what the rules may look at. What is left out is unknown to the core.
type Connection struct {
	Network     string `json:"network"`
	Type        string `json:"type"`
	Host        string `json:"host"`
	SniffHost   string `json:"sniff-host"`
	SrcIP       string `json:"src-ip"`
	DstIP       string `json:"dst-ip"`
	SrcPort     uint16 `json:"src-port"`
	DstPort     uint16 `json:"dst-port"`
	InPort      uint16 `json:"in-port"`
	InName      string `json:"in-name"`
	InUser      string `json:"in-user"`
	RematchName string `json:"rematch-name"`
	UID         uint32 `json:"uid"`
	Process     string `json:"process"`
	ProcessPath string `json:"process-path"`
	DSCP        uint8  `json:"dscp"`
}

// Answers is what the reference says to one file of cases.
type Answers struct {
	Reference string                   `json:"reference"`
	Files     map[string][]byte        `json:"files,omitempty"`
	RuleSets  map[string]RuleSetAnswer `json:"rule-sets,omitempty"`
	Rules     []Answer                 `json:"rules"`
}

// Answer is either the error a rule is refused with, or what it was read as and did.
type Answer struct {
	Rule    string `json:"rule"`
	Error   string `json:"error,omitempty"`
	Type    string `json:"type,omitempty"`
	Payload string `json:"payload,omitempty"`
	Target  string `json:"target,omitempty"`
	// Matches holds the target each matching connection is sent to.
	Matches map[string]string `json:"matches,omitempty"`
	// Resolves and FindsProcess name the connections for which the rule asked for the address of the host or for
	// the owner of the connection: a rule that asks when the reference does not costs a DNS query, or leaks one.
	Resolves     []string `json:"resolves,omitempty"`
	FindsProcess []string `json:"finds-process,omitempty"`
}

func readCases(path string) (*Cases, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	cases := &Cases{}
	if err := decoder.Decode(cases); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cases, nil
}

func answer(cases *Cases, reference string) (*Answers, error) {
	home, err := os.MkdirTemp("", "oracle")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(home)
	files, err := cases.Data.install(home)
	if err != nil {
		return nil, err
	}
	ruleSets, err := loadRuleSets(home, cases.RuleSets)
	if err != nil {
		return nil, err
	}

	names := sortedKeys(cases.Connections)
	for _, name := range names {
		if _, err := metadata(cases.Connections[name]); err != nil {
			return nil, fmt.Errorf("connection %s: %w", name, err)
		}
	}
	subRules := map[string][]C.Rule{}
	for _, name := range sortedKeys(cases.SubRules) {
		subRules[name] = nil
	}
	for _, name := range sortedKeys(cases.SubRules) {
		for _, line := range cases.SubRules[name] {
			rule, err := parse(line, subRules)
			if err != nil {
				return nil, fmt.Errorf("sub-rule %s: %s: %w", name, line, err)
			}
			subRules[name] = append(subRules[name], rule)
		}
	}

	answers := &Answers{Reference: reference, Files: files, RuleSets: ruleSets, Rules: []Answer{}}
	for _, line := range cases.Rules {
		rule, err := parse(line, subRules)
		if err != nil {
			answers.Rules = append(answers.Rules, Answer{Rule: line, Error: err.Error()})
			continue
		}
		found := Answer{
			Rule:    line,
			Type:    rule.RuleType().String(),
			Payload: rule.Payload(),
			Target:  rule.Adapter(),
			Matches: map[string]string{},
		}
		for _, name := range names {
			// A rule may note what it looked up in the metadata, so each gets its own.
			connection, _ := metadata(cases.Connections[name])
			resolves, findsProcess := false, false
			matched, target := rule.Match(connection, C.RuleMatchHelper{
				ResolveIP:   func() { resolves = true },
				FindProcess: func() { findsProcess = true },
			})
			if matched {
				found.Matches[name] = target
			}
			if resolves {
				found.Resolves = append(found.Resolves, name)
			}
			if findsProcess {
				found.FindsProcess = append(found.FindsProcess, name)
			}
		}
		answers.Rules = append(answers.Rules, found)
	}
	return answers, nil
}

// parse reads one line as mihomo's config package does, short of checking that the target exists.
func parse(line string, subRules map[string][]C.Rule) (C.Rule, error) {
	kind, payload, target, params := common.ParseRulePayload(line, true)
	if target == "" {
		return nil, fmt.Errorf("format invalid")
	}
	return rules.ParseRule(kind, payload, target, params, subRules)
}

func metadata(connection Connection) (*C.Metadata, error) {
	result := &C.Metadata{
		Host:        connection.Host,
		SniffHost:   connection.SniffHost,
		SrcPort:     connection.SrcPort,
		DstPort:     connection.DstPort,
		InPort:      connection.InPort,
		InName:      connection.InName,
		InUser:      connection.InUser,
		RematchName: connection.RematchName,
		Uid:         connection.UID,
		Process:     connection.Process,
		ProcessPath: connection.ProcessPath,
		DSCP:        connection.DSCP,
	}
	switch connection.Network {
	case "tcp":
		result.NetWork = C.TCP
	case "udp":
		result.NetWork = C.UDP
	default:
		return nil, fmt.Errorf("network %q", connection.Network)
	}
	if connection.Type != "" {
		kind, err := C.ParseType(strings.ToUpper(connection.Type))
		if err != nil {
			return nil, err
		}
		result.Type = *kind
	}
	for _, address := range []struct {
		text string
		to   *netip.Addr
	}{{connection.SrcIP, &result.SrcIP}, {connection.DstIP, &result.DstIP}} {
		if address.text == "" {
			continue
		}
		parsed, err := netip.ParseAddr(address.text)
		if err != nil {
			return nil, err
		}
		*address.to = parsed
	}
	return result, nil
}

func sortedKeys[V any](values map[string]V) []string {
	return slices.Sorted(maps.Keys(values))
}
