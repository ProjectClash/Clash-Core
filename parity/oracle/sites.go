package main

import (
	"fmt"
	"net/netip"
	_ "unsafe" // for go:linkname

	_ "github.com/metacubex/mihomo/adapter/outboundgroup"
	C "github.com/metacubex/mihomo/constant"
)

// SiteCases is one file of targets.
type SiteCases struct {
	Targets []SiteCase `json:"targets"`
}

// SiteCase is where a connection goes: to a name, an address or both.
type SiteCase struct {
	Host    string `json:"host,omitempty"`
	Address string `json:"address,omitempty"`
}

// SiteAnswers is what `load-balance` takes each of them for. Those that are the same get the same member.
type SiteAnswers struct {
	Reference string   `json:"reference"`
	Targets   []string `json:"targets"`
}

// The member itself cannot be compared, as the reference picks another key for its hash each time it starts.
//
//go:linkname siteOf github.com/metacubex/mihomo/adapter/outboundgroup.getKey
func siteOf(metadata *C.Metadata) string

func answerSites(cases *SiteCases, reference string) (*SiteAnswers, error) {
	answers := &SiteAnswers{Reference: reference, Targets: []string{}}
	for _, target := range cases.Targets {
		metadata := &C.Metadata{Host: target.Host}
		if target.Address != "" {
			address, err := netip.ParseAddr(target.Address)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", target.Host, err)
			}
			metadata.DstIP = address
		}
		answers.Targets = append(answers.Targets, siteOf(metadata))
	}
	return answers, nil
}
