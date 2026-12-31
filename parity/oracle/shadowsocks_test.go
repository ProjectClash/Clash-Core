//go:debug randseednop=0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	mihomolog "github.com/metacubex/mihomo/log"
	"io"
	mathrand "math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	shadowsocksservice "github.com/metacubex/sing-shadowsocks"
	"github.com/metacubex/sing-shadowsocks/shadowaead"
	"github.com/metacubex/sing-shadowsocks/shadowaead_2022"
	"github.com/metacubex/sing-shadowsocks/shadowstream"
	shadowsocks "github.com/metacubex/sing-shadowsocks2"
	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

// ShadowsocksCases is one file of talks between a client and a server of Shadowsocks.
type ShadowsocksCases struct {
	Cases map[string]ShadowsocksCase `json:"cases"`
}

// ShadowsocksCase says who speaks, how and about what. Bytes are given by how many there are: the one at n is n modulo
// 251.
type ShadowsocksCase struct {
	Cipher string `json:"cipher"`
	// Keys is how many keys lead to the server, for the edition of 2022. The byte at n of key k is 16k+n.
	Keys int `json:"keys"`
	// Target is where the connection goes.
	Target string `json:"target"`
	// Says is how many bytes the client writes at once, and Hears the same of the server.
	Says  []int `json:"says"`
	Hears []int `json:"hears"`
	// Packets go to each of these targets, and each comes back once.
	Packets []ShadowsocksPacket `json:"packets"`
}

// ShadowsocksPacket is where a packet goes, and how long it is.
type ShadowsocksPacket struct {
	To     string `json:"to"`
	Length int    `json:"length"`
}

// ShadowsocksAnswers is what went over the wire.
type ShadowsocksAnswers struct {
	Reference string                       `json:"reference"`
	Cases     map[string]ShadowsocksAnswer `json:"cases"`
}

// ShadowsocksAnswer holds bytes in hex.
type ShadowsocksAnswer struct {
	Request  string   `json:"request"`
	Response string   `json:"response"`
	Sent     []string `json:"sent"`
	Received []string `json:"received"`
}

// shadowsocksPassword is made up, for the ciphers that take any.
const shadowsocksPassword = "made up"

// shadowsocksTime is when all of this happens.
func shadowsocksTime() time.Time { return time.Unix(1_800_000_000, 0) }

var writeTalks = flag.Bool("write-talks", false, "write the answers of shadowsocks/ instead of comparing them")

// The client and the server of the reference talk to each other, and what goes over the wire has to be what the
// repository holds. The Rust tests of crates/clash-core/src/shadowsocks/ hold that client to it, byte by byte.
//
//	go test -run TestShadowsocksTalks . -write-talks   writes the answers
func TestShadowsocksTalks(t *testing.T) {
	_, err := run(filepath.Join("..", "shadowsocks"), *writeTalks, func(path string) (any, int, error) {
		cases := &ShadowsocksCases{}
		if err := readCases(path, cases); err != nil {
			return nil, 0, err
		}
		// A test is not built with what `reference` reads.
		version, err := exec.Command("go", "list", "-m", module).Output()
		if err != nil {
			return nil, 0, err
		}
		answers, err := answerShadowsocks(cases, strings.TrimSpace(string(version)))
		return answers, len(cases.Cases), err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The reference opens a server for each cipher, and the client in Rust speaks to all of them, over TCP and UDP.
func TestShadowsocksServers(t *testing.T) {
	cargo, err := exec.LookPath("cargo")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skip("cargo is not installed")
	}
	cases := &ShadowsocksCases{}
	if err := readCases(filepath.Join("..", "shadowsocks", "cases", "talks.json"), cases); err != nil {
		t.Fatal(err)
	}
	profile, servers, seen := "mode: rule\nrules: ['MATCH,DIRECT']\nlisteners:\n", []string{}, map[string]bool{}
	for _, held := range cases.Cases {
		name := fmt.Sprintf("%s-%d", held.Cipher, held.Keys)
		if held.Keys > 2 || seen[name] {
			continue
		}
		seen[name] = true
		keys, port := shadowsocksKeys(held), freePort()
		how := "password: " + strconv.Quote(shadowsocksPassword)
		if held.Keys > 0 {
			how = "password: " + strconv.Quote(keys[0])
		}
		if held.Keys > 1 {
			how += ", users: {user: " + strconv.Quote(keys[1]) + "}"
		}
		profile += fmt.Sprintf("  - {name: %s, type: shadowsocks, listen: 127.0.0.1, port: %d, udp: true, cipher: %s, %s}\n",
			name, port, held.Cipher, how)
		servers = append(servers, fmt.Sprintf("%s %d %d", held.Cipher, held.Keys, port))
	}
	if len(servers) < 32 {
		t.Fatalf("only %d servers", len(servers))
	}
	mihomolog.SetLevel(mihomolog.SILENT)
	C.SetHomeDir(t.TempDir())
	parsed, err := config.Parse([]byte(profile + "log-level: silent\n"))
	if err != nil {
		t.Fatal(err)
	}
	executor.ApplyConfig(parsed, true)
	command := exec.Command(cargo, "test", "--locked", "-p", "clash-core", "--lib", "--",
		"--ignored", "--exact", "--nocapture", "shadowsocks::tests::it_speaks_to_the_servers_of_the_reference")
	command.Dir = filepath.Join("..", "..")
	command.Env = append(os.Environ(), "SHADOWSOCKS_SERVERS="+strings.Join(servers, ","))
	output, err := command.CombinedOutput()
	t.Logf("%s", output)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), fmt.Sprintf("spoke to %d servers", len(servers))) {
		t.Fatal("not every server was spoken to")
	}
}

// chance gives the same bytes each time.
type chance struct {
	seed  [32]byte
	count uint64
	left  []byte
}

func (chance *chance) Read(out []byte) (int, error) {
	for index := range out {
		if len(chance.left) == 0 {
			chance.count++
			block := sha256.Sum256(binary.BigEndian.AppendUint64(chance.seed[:], chance.count))
			chance.left = block[:]
		}
		out[index], chance.left = chance.left[0], chance.left[1:]
	}
	return len(out), nil
}

// zeros gives memory that is all zeros. The reference pads with what its buffers held before.
type zeros struct{}

func (zeros) Get(size int) []byte { return make([]byte, size) }
func (zeros) Put([]byte) error    { return nil }

func pattern(count int) []byte {
	out := make([]byte, count)
	for index := range out {
		out[index] = byte(index % 251)
	}
	return out
}

// answerShadowsocks lets the client and the server of the reference talk. Nothing else may ask for random bytes meanwhile.
func answerShadowsocks(cases *ShadowsocksCases, version string) (*ShadowsocksAnswers, error) {
	answers := &ShadowsocksAnswers{Reference: version, Cases: map[string]ShadowsocksAnswer{}}
	real := rand.Reader
	memory := buf.DefaultAllocator
	buf.DefaultAllocator = zeros{}
	defer func() { rand.Reader, buf.DefaultAllocator = real, memory }()
	names := []string{}
	for name := range cases.Cases {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		seed := sha256.Sum256([]byte(name))
		rand.Reader = &chance{seed: seed}
		mathrand.Seed(int64(binary.BigEndian.Uint64(seed[:])))
		answer, err := talk(cases.Cases[name])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		answers.Cases[name] = answer
	}
	return answers, nil
}

// wire keeps what is written, and gives what it was filled with.
type wire struct {
	net.Conn
	in  io.Reader
	out bytes.Buffer
}

func (wire *wire) Read(out []byte) (int, error)     { return wire.in.Read(out) }
func (wire *wire) Write(bytes []byte) (int, error)  { return wire.out.Write(bytes) }
func (wire *wire) Close() error                     { return nil }
func (wire *wire) SetDeadline(time.Time) error      { return nil }
func (wire *wire) SetReadDeadline(time.Time) error  { return nil }
func (wire *wire) SetWriteDeadline(time.Time) error { return nil }

// packetWire is where the server writes its packets.
type packetWire struct {
	N.PacketConn
	written chan []byte
}

func (wire *packetWire) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	wire.written <- bytes.Clone(buffer.Bytes())
	buffer.Release()
	return nil
}

func (wire *packetWire) FrontHeadroom() int { return 0 }

// target is what the server reaches. It takes what the client says, and answers.
type target struct {
	held   ShadowsocksCase
	failed chan error
}

func (target *target) NewConnection(_ context.Context, conn net.Conn, metadata M.Metadata) error {
	if metadata.Destination.String() != target.held.Target {
		return fmt.Errorf("the server was asked for %s", metadata.Destination)
	}
	for _, count := range target.held.Says {
		if err := expect(conn, count); err != nil {
			return err
		}
	}
	for _, count := range target.held.Hears {
		if _, err := conn.Write(pattern(count)); err != nil {
			return err
		}
	}
	return nil
}

func (target *target) NewPacketConnection(_ context.Context, conn N.PacketConn, _ M.Metadata) error {
	for _, packet := range target.held.Packets {
		in := buf.NewPacket()
		to, err := conn.ReadPacket(in)
		if err == nil && (to.String() != packet.To || !bytes.Equal(in.Bytes(), pattern(packet.Length))) {
			err = fmt.Errorf("the server got %d bytes for %s", in.Len(), to)
		}
		if err == nil {
			out := buf.NewSize(4096)
			out.Resize(2048, 0)
			_, _ = out.Write(pattern(packet.Length))
			err = conn.WritePacket(out, to)
		}
		if err != nil {
			target.failed <- err
			return err
		}
	}
	return nil
}

func (target *target) NewError(_ context.Context, err error) { target.failed <- err }

func expect(conn io.Reader, count int) error {
	in := make([]byte, count)
	if _, err := io.ReadFull(conn, in); err != nil {
		return err
	}
	if !bytes.Equal(in, pattern(count)) {
		return errors.New("something else was read")
	}
	return nil
}

func shadowsocksServer(held ShadowsocksCase, keys []string, handler shadowsocksservice.Handler) (interface {
	N.TCPConnectionHandler
	N.UDPHandler
}, error) {
	const idle = 60
	switch {
	case held.Cipher == "none":
		return shadowsocksservice.NewNoneService(idle, handler), nil
	case slices.Contains(shadowaead.List, held.Cipher):
		return shadowaead.NewService(held.Cipher, nil, shadowsocksPassword, idle, handler)
	case slices.Contains(shadowstream.List, held.Cipher):
		return shadowstream.NewService(held.Cipher, nil, shadowsocksPassword, idle, handler)
	case len(keys) == 1:
		return shadowaead_2022.NewServiceWithPassword(held.Cipher, keys[0], idle, handler, shadowsocksTime)
	}
	service, err := shadowaead_2022.NewMultiServiceWithPassword[string](held.Cipher, keys[0], idle, handler, shadowsocksTime)
	if err != nil {
		return nil, err
	}
	return service, service.UpdateUsersWithPasswords([]string{"user"}, keys[1:])
}

func talk(held ShadowsocksCase) (answer ShadowsocksAnswer, err error) {
	keys := shadowsocksKeys(held)
	password := shadowsocksPassword
	if held.Keys > 0 {
		password = strings.Join(keys, ":")
	}
	method, err := shadowsocks.CreateMethod(held.Cipher, shadowsocks.MethodOptions{
		Password: password,
		TimeFunc: shadowsocksTime,
	})
	if err != nil {
		return answer, err
	}
	handler := &target{held: held, failed: make(chan error, 8)}
	// With more than one key in between there is no server of the reference that knows them all, but the client is one.
	var server interface {
		N.TCPConnectionHandler
		N.UDPHandler
	}
	if held.Keys < 3 {
		if server, err = shadowsocksServer(held, keys, handler); err != nil {
			return answer, err
		}
	}

	ours := &wire{}
	client, err := method.DialConn(ours, M.ParseSocksaddr(held.Target))
	if err != nil {
		return answer, err
	}
	for _, count := range held.Says {
		if _, err := client.Write(pattern(count)); err != nil {
			return answer, err
		}
	}
	answer.Request = hex.EncodeToString(ours.out.Bytes())
	if server != nil {
		theirs := &wire{in: bytes.NewReader(ours.out.Bytes())}
		if err := server.NewConnection(context.Background(), theirs, M.Metadata{}); err != nil {
			return answer, err
		}
		answer.Response = hex.EncodeToString(theirs.out.Bytes())
		ours.in = &theirs.out
		for _, count := range held.Hears {
			if err := expect(client, count); err != nil {
				return answer, fmt.Errorf("the client: %w", err)
			}
		}
	}

	sender := &wire{}
	packets := method.DialPacketConn(sender)
	back := &packetWire{written: make(chan []byte, 1)}
	source := M.ParseSocksaddr("192.0.2.9:1234")
	for _, packet := range held.Packets {
		to := M.ParseSocksaddr(packet.To)
		sender.out.Reset()
		if _, err := packets.WriteTo(pattern(packet.Length), to.UDPAddr()); err != nil {
			return answer, err
		}
		answer.Sent = append(answer.Sent, hex.EncodeToString(sender.out.Bytes()))
		if server == nil {
			continue
		}
		in := buf.NewPacket()
		_, _ = in.Write(sender.out.Bytes())
		if err := server.NewPacket(context.Background(), back, in, M.Metadata{Source: source}); err != nil {
			return answer, err
		}
		var came []byte
		select {
		case came = <-back.written:
		case err := <-handler.failed:
			return answer, err
		case <-time.After(patience):
			return answer, errors.New("no packet came back")
		}
		answer.Received = append(answer.Received, hex.EncodeToString(came))
		sender.in = bytes.NewReader(came)
		out := make([]byte, 65535)
		count, from, err := packets.ReadFrom(out)
		if err != nil {
			return answer, err
		}
		if from.String() != packet.To || !bytes.Equal(out[:count], pattern(packet.Length)) {
			return answer, fmt.Errorf("the client got %d bytes from %s", count, from)
		}
	}
	return answer, nil
}

// shadowsocksKeys makes the keys of a case up.
func shadowsocksKeys(held ShadowsocksCase) []string {
	keys := make([]string, held.Keys)
	for index := range keys {
		length := 32
		if strings.Contains(held.Cipher, "128") {
			length = 16
		}
		key := make([]byte, length)
		for at := range key {
			key[at] = byte(16*index + at)
		}
		keys[index] = base64.StdEncoding.EncodeToString(key)
	}
	return keys
}
