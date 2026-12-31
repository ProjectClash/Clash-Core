package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/router"
	"github.com/metacubex/mihomo/component/mmdb"
	"github.com/metacubex/mihomo/component/resource"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	mihomolog "github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rules"
	"github.com/metacubex/mihomo/rules/provider"
	"google.golang.org/protobuf/proto"
)

// Data is what the rules of one file look things up in. The files are built from it, so that no real list or database
// ends up in the repository, and stand in the answers, so that this core reads the very same ones.
type Data struct {
	GeoSite []SiteList `json:"geosite"`
	// GeoIP turns on `geodata-mode`, in which GEOIP asks GeoIP.dat and not the country database.
	GeoIP   []AddressList `json:"geoip"`
	Country *Database     `json:"country"`
	ASN     *Database     `json:"asn"`
}

// SiteList is one list of GeoSite.dat.
type SiteList struct {
	Name    string   `json:"name"`
	Domains []Domain `json:"domains"`
}

// Domain is one entry of a list: plain, regex, domain or full.
type Domain struct {
	Type       string   `json:"type"`
	Value      string   `json:"value"`
	Attributes []string `json:"attributes"`
}

// AddressList is one list of GeoIP.dat.
type AddressList struct {
	Name     string   `json:"name"`
	Prefixes []string `json:"prefixes"`
}

// Database is a file in the format of MaxMind.
type Database struct {
	Type       string         `json:"type"`
	IPVersion  int            `json:"ip-version"`
	RecordSize int            `json:"record-size"`
	Records    map[string]any `json:"records"`
}

// RuleSet is the file of one rule provider: its text, the text of the rule set it is converted from, or its bytes.
type RuleSet struct {
	Behavior string `json:"behavior"`
	Format   string `json:"format"`
	Text     string `json:"text"`
	Convert  string `json:"convert"`
	// Packed is in hexadecimal and gets compressed, Hex is taken as it is.
	Packed string `json:"packed"`
	Hex    string `json:"hex"`
}

// RuleSetAnswer is what became of a rule set.
type RuleSetAnswer struct {
	// Data holds the file when it is not text.
	Data  []byte `json:"data,omitempty"`
	Error string `json:"error,omitempty"`
	Count int    `json:"count"`
	// Warnings names the lines it left out.
	Warnings []string `json:"warnings,omitempty"`
}

// files makes the files, by the names that the reference gives them.
func (data *Data) files() (map[string][]byte, error) {
	files := map[string][]byte{}
	if data.GeoSite != nil {
		text, err := siteFile(data.GeoSite)
		if err != nil {
			return nil, err
		}
		files["GeoSite.dat"] = text
	}
	if data.GeoIP != nil {
		text, err := addressFile(data.GeoIP)
		if err != nil {
			return nil, err
		}
		files["GeoIP.dat"] = text
	}
	for name, database := range map[string]*Database{"geoip.metadb": data.Country, "ASN.mmdb": data.ASN} {
		if database == nil {
			continue
		}
		text, err := database.file()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		files[name] = text
	}
	return files, nil
}

// install puts the files where the reference looks for them and makes it forget those of the last case.
func (data *Data) install(home string) (map[string][]byte, error) {
	files, err := data.files()
	if err != nil {
		return nil, err
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(home, name), text, 0o600); err != nil {
			return nil, err
		}
	}
	C.SetHomeDir(home)
	geodata.SetGeodataMode(data.GeoIP != nil)
	geodata.ClearGeoSiteCache()
	geodata.ClearGeoIPCache()
	mmdb.ReloadIP()
	mmdb.ReloadASN()
	return files, nil
}

func siteFile(lists []SiteList) ([]byte, error) {
	file := &router.GeoSiteList{}
	for _, list := range lists {
		site := &router.GeoSite{CountryCode: list.Name}
		for _, domain := range list.Domains {
			kind, ok := map[string]router.Domain_Type{
				"plain": router.Domain_Plain, "regex": router.Domain_Regex,
				"domain": router.Domain_Domain, "full": router.Domain_Full,
			}[domain.Type]
			if !ok {
				return nil, fmt.Errorf("domain type %q", domain.Type)
			}
			entry := &router.Domain{Type: kind, Value: domain.Value}
			for _, key := range domain.Attributes {
				entry.Attribute = append(entry.Attribute, &router.Domain_Attribute{
					Key: key, TypedValue: &router.Domain_Attribute_BoolValue{BoolValue: true},
				})
			}
			site.Domain = append(site.Domain, entry)
		}
		file.Entry = append(file.Entry, site)
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(file)
}

func addressFile(lists []AddressList) ([]byte, error) {
	file := &router.GeoIPList{}
	for _, list := range lists {
		entry := &router.GeoIP{CountryCode: list.Name}
		for _, text := range list.Prefixes {
			prefix, err := netip.ParsePrefix(text)
			if err != nil {
				return nil, err
			}
			entry.Cidr = append(entry.Cidr, &router.CIDR{Ip: prefix.Addr().AsSlice(), Prefix: uint32(prefix.Bits())})
		}
		file.Entry = append(file.Entry, entry)
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(file)
}

func (database *Database) file() ([]byte, error) {
	tree, err := mmdbwriter.New(mmdbwriter.Options{
		BuildEpoch:              1,
		DatabaseType:            database.Type,
		IPVersion:               database.IPVersion,
		RecordSize:              database.RecordSize,
		IncludeReservedNetworks: true,
	})
	if err != nil {
		return nil, err
	}
	for _, text := range sortedKeys(database.Records) {
		_, network, err := net.ParseCIDR(text)
		if err != nil {
			return nil, err
		}
		record, err := databaseValue(database.Records[text])
		if err != nil {
			return nil, err
		}
		if err := tree.Insert(network, record); err != nil {
			return nil, err
		}
	}
	var file bytes.Buffer
	_, err = tree.WriteTo(&file)
	return file.Bytes(), err
}

func databaseValue(value any) (mmdbtype.DataType, error) {
	switch value := value.(type) {
	case string:
		return mmdbtype.String(value), nil
	case bool:
		return mmdbtype.Bool(value), nil
	case float64:
		return mmdbtype.Uint32(value), nil
	case []any:
		result := mmdbtype.Slice{}
		for _, item := range value {
			item, err := databaseValue(item)
			if err != nil {
				return nil, err
			}
			result = append(result, item)
		}
		return result, nil
	case map[string]any:
		result := mmdbtype.Map{}
		for key, item := range value {
			item, err := databaseValue(item)
			if err != nil {
				return nil, err
			}
			result[mmdbtype.String(key)] = item
		}
		return result, nil
	default:
		return nil, fmt.Errorf("a database holds no %T", value)
	}
}

// bytes returns the file and whether an answer has to carry it.
func (set RuleSet) bytes() ([]byte, bool, error) {
	switch {
	case set.Convert != "":
		behavior, err := P.ParseBehavior(set.Behavior)
		if err != nil {
			return nil, false, err
		}
		var file bytes.Buffer
		err = provider.ConvertToMrs([]byte(set.Text), behavior, map[string]P.RuleFormat{
			"yaml": P.YamlRule, "text": P.TextRule,
		}[set.Convert], &file)
		return file.Bytes(), true, err
	case set.Packed != "":
		content, err := hex.DecodeString(strings.ReplaceAll(set.Packed, " ", ""))
		if err != nil {
			return nil, false, err
		}
		encoder, err := zstd.NewWriter(nil)
		if err != nil {
			return nil, false, err
		}
		return encoder.EncodeAll(content, nil), true, nil
	case set.Hex != "":
		content, err := hex.DecodeString(strings.ReplaceAll(set.Hex, " ", ""))
		return content, true, err
	default:
		return []byte(set.Text), false, nil
	}
}

type tunnel map[string]P.RuleProvider

func (tunnel) Providers() map[string]P.ProxyProvider      { return nil }
func (t tunnel) RuleProviders() map[string]P.RuleProvider { return t }
func (tunnel) RuleUpdateCallback() *utils.Callback[P.RuleProvider] {
	return utils.NewCallback[P.RuleProvider]()
}

// loadRuleSets reads every rule set the way the core does when it starts, and makes them known to the rules.
func loadRuleSets(home string, sets map[string]RuleSet) (map[string]RuleSetAnswer, error) {
	answers, providers := map[string]RuleSetAnswer{}, tunnel{}
	provider.SetTunnel(providers)
	for _, name := range sortedKeys(sets) {
		set := sets[name]
		file, carry, err := set.bytes()
		if err != nil {
			return nil, fmt.Errorf("rule set %s: %w", name, err)
		}
		path := filepath.Join(home, name+".set")
		if err := os.WriteFile(path, file, 0o600); err != nil {
			return nil, err
		}
		answer := RuleSetAnswer{}
		if carry {
			answer.Data = file
		}
		loaded, err := provider.ParseRuleProvider(name, map[string]any{
			"type": "file", "path": path, "behavior": set.Behavior, "format": set.Format,
		}, rules.ParseRule, func(string) resource.BundleFile { return nil })
		if err != nil {
			answer.Error = err.Error()
			answers[name] = answer
			continue
		}
		warnings, err := listen(loaded.Initial)
		if err != nil {
			// The core looks for the file once more, and says everything twice.
			answer.Error = err.Error()
		} else {
			answer.Count, answer.Warnings = loaded.Count(), warnings
		}
		answers[name] = answer
		providers[name] = loaded
	}
	return answers, nil
}

// listen returns the warnings the core logs during a call.
func listen(call func() error) ([]string, error) {
	const last = "the oracle has heard enough"
	events := mihomolog.Subscribe()
	defer mihomolog.UnSubscribe(events)
	done := make(chan error, 1)
	go func() {
		err := call()
		mihomolog.Errorln(last)
		done <- err
	}()
	var warnings []string
	for event := range events {
		if event.Payload == last {
			return warnings, <-done
		}
		if event.LogLevel == mihomolog.WARNING {
			warnings = append(warnings, event.Payload)
		}
	}
	return nil, errors.New("the log ended early")
}
