package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	mihomolog "github.com/metacubex/mihomo/log"
)

// ProxyCase is a server of the reference, and how a proxy speaks to it. Both are the fields of a profile, as YAML writes
// them on one line. $certificate, $key and $fingerprint are for TLS: a server.example that only the last of
// them makes known.
type ProxyCase struct {
	// Listener is an entry of `listeners`, without its name and its address.
	Listener string `json:"listener"`
	// Proxy is an entry of `proxies`, without its name, server and port.
	Proxy string `json:"proxy"`
	// Wrong are entries that the server must not take.
	Wrong []string `json:"wrong,omitempty"`
	// Packets is how long the longest packet is that gets through. 0 if there are none.
	Packets int `json:"packets"`
	// IsChecked tells whether the protocol notices that bytes were changed.
	IsChecked bool `json:"is-checked"`
	// Port is where the server listens.
	Port int `json:"port"`
}

// The client in Rust speaks to servers of the reference, for every file in proxies/. Nothing is recorded: whether they
// understand each other is the answer.
func TestProxies(t *testing.T) {
	// Two of the servers stand behind each other, which the reference takes for a loop. It looks once, when it starts.
	const mayLoop = "DISABLE_LOOPBACK_DETECTOR"
	if os.Getenv(mayLoop) == "" {
		again := exec.Command(os.Args[0], "-test.run=^TestProxies$", "-test.v")
		again.Env = append(os.Environ(), mayLoop+"=1")
		again.Stdout, again.Stderr = os.Stdout, os.Stderr
		if err := again.Run(); err != nil {
			t.Fatal(err)
		}
		return
	}
	cargo, err := exec.LookPath("cargo")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skip("cargo is not installed")
	}
	paths, err := filepath.Glob(filepath.Join("..", "proxies", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatal("no cases", err)
	}
	cases := map[string]*ProxyCase{}
	fill := certificateFor(t, "server.example")
	profile := "mode: rule\nipv6: true\nlog-level: silent\nrules: ['MATCH,DIRECT']\nlisteners:\n"
	// A part of the name of a case, to try that one alone.
	only := os.Getenv("ONLY")
	for _, path := range paths {
		held := map[string]*ProxyCase{}
		text, err := os.ReadFile(path)
		if err == nil {
			err = json.Unmarshal(text, &held)
		}
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		for name, one := range held {
			name = strings.TrimSuffix(filepath.Base(path), ".json") + "/" + name
			if !strings.Contains(name, only) {
				continue
			}
			one.Port = freePort()
			one.Proxy = fill.Replace(one.Proxy)
			for index := range one.Wrong {
				one.Wrong[index] = fill.Replace(one.Wrong[index])
			}
			cases[name] = one
			profile += fmt.Sprintf("  - {name: %s, listen: 127.0.0.1, port: %d, %s}\n", strconv.Quote(name), one.Port, fill.Replace(one.Listener))
		}
	}
	mihomolog.SetLevel(mihomolog.SILENT)
	C.SetHomeDir(t.TempDir())
	parsed, err := config.Parse([]byte(profile))
	if err != nil {
		t.Fatal(err)
	}
	executor.ApplyConfig(parsed, true)
	text, err := json.Marshal(cases)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "proxies.json")
	if err := os.WriteFile(file, text, 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(cargo, "test", "--locked", "-p", "clash-core", "--test", "proxies", "--", "--ignored", "--nocapture")
	command.Dir = filepath.Join("..", "..")
	command.Env = append(os.Environ(), "PROXY_CASES="+file)
	var held bytes.Buffer
	command.Stdout = io.MultiWriter(&held, os.Stderr)
	command.Stderr = command.Stdout
	err = command.Run()
	output := held.Bytes()
	if err != nil {
		t.Fatalf("%s\n%v", output, err)
	}
	spoken := regexp.MustCompile(`(?m)^spoke (.*)$`).FindAllStringSubmatch(string(output), -1)
	all := []string{}
	for _, line := range spoken {
		all = append(all, line[1])
	}
	for name := range cases {
		if !slices.Contains(all, name) {
			t.Errorf("%s was not spoken to", name)
		}
	}
	t.Logf("%d servers", len(all))
}

// certificateFor makes a certificate up, and gives what stands for it in a case.
func certificateFor(t *testing.T, name string) *strings.Replacer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	own, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	quote := func(kind string, held []byte) string {
		return strconv.Quote(string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: held})))
	}
	digest := sha256.Sum256(own)
	return strings.NewReplacer(
		"$certificate", quote("CERTIFICATE", own),
		"$key", quote("PRIVATE "+"KEY", private),
		"$fingerprint", strconv.Quote(hex.EncodeToString(digest[:])),
	)
}
