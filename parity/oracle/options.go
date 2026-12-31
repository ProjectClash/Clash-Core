package main

import (
	"encoding"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/structure"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
	"go.yaml.in/yaml/v3"
)

// OptionCases is one file of proxies or listeners. Only their fields are read: nothing is made of them, so that a cipher
// nobody knows is no error here.
type OptionCases struct {
	Options map[string]OptionCase `json:"options"`
}

// OptionCase is the type of one, and its other fields.
type OptionCase struct {
	Type   string          `json:"type"`
	Fields json.RawMessage `json:"fields"`
}

// OptionAnswers is what the reference reads.
type OptionAnswers struct {
	Reference string                  `json:"reference"`
	Options   map[string]OptionAnswer `json:"options"`
}

// OptionAnswer is what does not fit, or every field that is not zero.
type OptionAnswer struct {
	Error  string         `json:"error,omitempty"`
	Fields map[string]any `json:"fields,omitempty"`
}

// proxyOptions makes what adapter.ParseProxy reads each type into.
var proxyOptions = map[string]func() any{
	"ss":          func() any { return &outbound.ShadowSocksOption{} },
	"ssr":         func() any { return &outbound.ShadowSocksROption{} },
	"socks5":      func() any { return &outbound.Socks5Option{} },
	"http":        func() any { return &outbound.HttpOption{} },
	"vmess":       func() any { return &outbound.VmessOption{} },
	"vless":       func() any { return &outbound.VlessOption{} },
	"snell":       func() any { return &outbound.SnellOption{} },
	"trojan":      func() any { return &outbound.TrojanOption{} },
	"hysteria":    func() any { return &outbound.HysteriaOption{} },
	"hysteria2":   func() any { return &outbound.Hysteria2Option{} },
	"wireguard":   func() any { return &outbound.WireGuardOption{} },
	"tuic":        func() any { return &outbound.TuicOption{} },
	"shadowquic":  func() any { return &outbound.ShadowQuicOption{} },
	"gost-relay":  func() any { return &outbound.GostRelayOption{} },
	"direct":      func() any { return &outbound.DirectOption{} },
	"dns":         func() any { return &outbound.DnsOption{} },
	"reject":      func() any { return &outbound.RejectOption{} },
	"rematch":     func() any { return &outbound.RematchOption{} },
	"ssh":         func() any { return &outbound.SshOption{} },
	"mieru":       func() any { return &outbound.MieruOption{} },
	"anytls":      func() any { return &outbound.AnyTLSOption{} },
	"sudoku":      func() any { return &outbound.SudokuOption{} },
	"masque":      func() any { return &outbound.MasqueOption{} },
	"trusttunnel": func() any { return &outbound.TrustTunnelOption{} },
	"naive":       func() any { return &outbound.NaiveOption{} },
	"openvpn":     func() any { return &outbound.OpenVPNOption{} },
	"tailscale":   func() any { return &outbound.TailscaleOption{} },
	"zerotier":    func() any { return &outbound.ZeroTierOption{} },
	"easytier":    func() any { return &outbound.EasyTierOption{} },
	// Not a type, but what any of them may have.
	"smux": func() any { return &outbound.SingMuxOption{} },
}

// listenerOptions makes what listener.ParseListener reads each type into, with the same values from the start.
var listenerOptions = map[string]func() any{
	"socks":       func() any { return &inbound.SocksOption{UDP: true} },
	"http":        func() any { return &inbound.HTTPOption{} },
	"tproxy":      func() any { return &inbound.TProxyOption{UDP: true} },
	"redir":       func() any { return &inbound.RedirOption{} },
	"mixed":       func() any { return &inbound.MixedOption{UDP: true} },
	"tunnel":      func() any { return &inbound.TunnelOption{} },
	"tun":         func() any { return &inbound.TunOption{Stack: C.TunMips, DNSHijack: []string{"0.0.0.0:53"}} },
	"shadowsocks": func() any { return &inbound.ShadowSocksOption{UDP: true} },
	"snell":       func() any { return &inbound.SnellOption{UDP: true} },
	"vmess":       func() any { return &inbound.VmessOption{} },
	"vless":       func() any { return &inbound.VlessOption{} },
	"trojan":      func() any { return &inbound.TrojanOption{} },
	"hysteria2":   func() any { return &inbound.Hysteria2Option{} },
	"hysteria2-realm": func() any {
		return inbound.DefaultHysteria2RealmServerOption()
	},
	"tuic": func() any {
		return &inbound.TuicOption{
			MaxIdleTime: 15000, AuthenticationTimeout: 1000, ALPN: []string{"h3"},
			MaxUdpRelayPacketSize: 1500, CongestionController: "bbr",
		}
	},
	"shadowquic": func() any {
		return &inbound.ShadowQuicOption{
			MaxIdleTime: 30000, ALPN: []string{"h3"}, MaxDatagramFrameSize: 1400,
			CongestionController: "bbr", ZeroRTT: true,
		}
	},
	"anytls":      func() any { return &inbound.AnyTLSOption{} },
	"mieru":       func() any { return &inbound.MieruOption{} },
	"sudoku":      func() any { return &inbound.SudokuOption{} },
	"trusttunnel": func() any { return &inbound.TrustTunnelOption{} },
	"naive":       func() any { return &inbound.NaiveOption{} },
}

func answerOptions(cases *OptionCases, reference string, makers map[string]func() any, tag string) (*OptionAnswers, error) {
	answers := &OptionAnswers{Reference: reference, Options: map[string]OptionAnswer{}}
	decoder := structure.NewDecoder(structure.Option{
		TagName: tag, WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer,
	})
	for _, name := range sortedKeys(cases.Options) {
		held := cases.Options[name]
		maker, ok := makers[held.Type]
		if !ok {
			return nil, fmt.Errorf("%s: no type %q", name, held.Type)
		}
		// As in a profile, so that numbers come as they do there.
		fields := map[string]any{}
		if err := yaml.Unmarshal(held.Fields, &fields); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		// Go goes through a map in any order.
		var answer *OptionAnswer
		for range 20 {
			options := maker()
			again := OptionAnswer{}
			if err := decoder.Decode(fields, options); err != nil {
				again.Error = err.Error()
			} else {
				again.Fields = shownFields(reflect.ValueOf(options).Elem(), tag)
			}
			if answer != nil && !reflect.DeepEqual(*answer, again) {
				return nil, fmt.Errorf("%s: %w", name, errChance)
			}
			answer = &again
		}
		answers.Options[name] = *answer
	}
	return answers, nil
}

// shownFields names the fields of a struct as a profile does, without those that are zero.
func shownFields(value reflect.Value, tag string) map[string]any {
	fields := map[string]any{}
	for index := range value.NumField() {
		field := value.Type().Field(index)
		name, _, _ := strings.Cut(field.Tag.Get(tag), ",")
		switch {
		case field.Anonymous:
			for name, held := range shownFields(value.Field(index), tag) {
				fields[name] = held
			}
		case name == "-":
		case value.Field(index).IsZero() && !isWord(value.Field(index)):
		case name == "":
			fields[field.Name] = shown(value.Field(index), tag)
		default:
			fields[name] = shown(value.Field(index), tag)
		}
	}
	return fields
}

// isWord tells a number that a profile writes as a word. Its zero is a word like any other.
func isWord(value reflect.Value) bool {
	_, ok := value.Interface().(encoding.TextMarshaler)
	return ok && value.Kind() != reflect.Pointer
}

func shown(value reflect.Value, tag string) any {
	if text, ok := value.Interface().(encoding.TextMarshaler); ok && value.Kind() != reflect.Pointer {
		text, err := text.MarshalText()
		if err != nil {
			return err.Error()
		}
		return string(text)
	}
	switch value.Kind() {
	case reflect.Pointer:
		if value.IsNil() {
			return nil
		}
		return shown(value.Elem(), tag)
	case reflect.Struct:
		return shownFields(value, tag)
	case reflect.Slice:
		items := []any{}
		for index := range value.Len() {
			items = append(items, shown(value.Index(index), tag))
		}
		return items
	case reflect.Map:
		items := map[string]any{}
		for _, key := range value.MapKeys() {
			items[key.String()] = shown(value.MapIndex(key), tag)
		}
		return items
	default:
		return nameKeys(value.Interface())
	}
}
