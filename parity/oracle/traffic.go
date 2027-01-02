package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub"
)

// TrafficCases is one file of what clients say to the core.
type TrafficCases struct {
	Cases map[string]TrafficCase `json:"cases"`
}

// TrafficCase is a profile and a client's script. Each character of a script stands for one byte. $MIXED, $HTTP, $SOCKS
// and others are free ports for the core to open. $web, $echo, $packets and $nobody are the addresses of servers, and
// $web: and so on the four bytes and the two of an address and its port, $web:: the latter alone, %web its number.
type TrafficCase struct {
	Profile string     `json:"profile"`
	Script  [][]string `json:"script"`
}

// TrafficAnswers is what came back.
type TrafficAnswers struct {
	Reference string                   `json:"reference"`
	Cases     map[string]TrafficAnswer `json:"cases"`
}

// TrafficAnswer is what the client read at each step that reads, and what the servers were asked.
type TrafficAnswer struct {
	Read []string `json:"read"`
	Web  []string `json:"web,omitempty"`
	// What the servers of DNS were asked, in the order of the alphabet.
	Names []string `json:"names,omitempty"`
}

const patience = 7 * time.Second

// settling is how long the core may take for what it does once a client has its answer.
const settling = 500 * time.Millisecond

func answerTraffic(cases *TrafficCases, reference string) (*TrafficAnswers, error) {
	answers := &TrafficAnswers{Reference: reference, Cases: map[string]TrafficAnswer{}}
	var mutex sync.Mutex
	var wait sync.WaitGroup
	var problems []error
	room := make(chan struct{}, 16)
	for name, held := range cases.Cases {
		wait.Go(func() {
			room <- struct{}{}
			defer func() { <-room }()
			answer, err := answerScript(held)
			mutex.Lock()
			defer mutex.Unlock()
			if err != nil {
				problems = append(problems, fmt.Errorf("%s: %w", name, err))
			}
			answers.Cases[name] = answer
		})
	}
	wait.Wait()
	return answers, errors.Join(problems...)
}

// serveProfile runs the reference with a profile until its input ends.
func serveProfile(home string) error {
	C.SetHomeDir(home)
	C.SetConfig(filepath.Join(home, "config.yaml"))
	input := bufio.NewReader(os.Stdin)
	text, err := input.ReadString(0)
	if err != nil {
		return err
	}
	C.Version = "v1.19.36"
	parsed, err := config.Parse([]byte(strings.TrimSuffix(text, "\x00")))
	if err != nil {
		return err
	}
	hub.ApplyConfig(parsed)
	fmt.Println("ready")
	_, err = io.Copy(io.Discard, input)
	return err
}

func answerScript(held TrafficCase) (answer TrafficAnswer, err error) {
	world, err := newWorld()
	if err != nil {
		return answer, err
	}
	defer world.close()
	home, err := os.MkdirTemp("", "oracle")
	if err != nil {
		return answer, err
	}
	defer os.RemoveAll(home)
	program, err := os.Executable()
	if err != nil {
		return answer, err
	}
	command := exec.Command(program, "-serve", home)
	input, err := command.StdinPipe()
	if err != nil {
		return answer, err
	}
	output, err := command.StdoutPipe()
	if err != nil {
		return answer, err
	}
	if err := command.Start(); err != nil {
		return answer, err
	}
	defer func() {
		_ = input.Close()
		_ = command.Process.Kill()
		_ = command.Wait()
	}()
	if _, err := io.WriteString(input, world.fill(held.Profile)+"\x00"); err != nil {
		return answer, err
	}
	// The profile turns its log on again.
	lines := bufio.NewReader(output)
	for {
		line, err := lines.ReadString('\n')
		if err != nil {
			return answer, fmt.Errorf("the reference does not start: %w", err)
		}
		if line == "ready\n" {
			break
		}
	}
	go func() { _, _ = io.Copy(io.Discard, lines) }()
	if strings.Contains(held.Profile, "$DNS") {
		waitForNames(world.fill("$DNS"))
	}
	world.names = append(world.names, "$home", home)
	answer.Read, err = world.play(held.Script)
	time.Sleep(settling)
	world.mutex.Lock()
	defer world.mutex.Unlock()
	answer.Web = slices.Clone(world.asked)
	if strings.Contains(held.Profile, "$API") {
		answer.Web = settled(answer.Web)
	}
	answer.Names = slices.Sorted(slices.Values(world.lookups))
	return answer, err
}

// world is what is around a core: servers, and names for their addresses.
type world struct {
	names     []string
	listeners []io.Closer
	mutex     sync.Mutex
	asked     []string
	count     int
	// What the servers of DNS were asked.
	lookups []string
}

var nextPort atomic.Uint32

// freePort returns a port that nobody else gets, below those that a system gives out. Its bytes are no text.
func freePort() int {
	for {
		port := 20000 + int(nextPort.Add(1)%6000)
		if port&0x80 == 0 {
			continue
		}
		if listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			_ = listener.Close()
			return port
		}
	}
}

func newWorld() (*world, error) {
	world := &world{}
	for name, serve := range map[string]func(net.Conn){"echo": echo, "web": world.web} {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		world.listeners = append(world.listeners, listener)
		world.name(name, listener.Addr().(*net.TCPAddr).Port)
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go serve(conn)
			}
		}()
	}
	packets, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	world.listeners = append(world.listeners, packets)
	world.name("packets", packets.LocalAddr().(*net.UDPAddr).Port)
	go func() {
		buffer := make([]byte, 65535)
		for {
			count, from, err := packets.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = packets.WriteTo(append([]byte("re: "), buffer[:count]...), from)
		}
	}()
	if err := world.serveNames(); err != nil {
		return nil, err
	}
	for _, name := range []string{"nobody", "MIXED", "HTTP", "SOCKS", "OTHER", "DNS", "API"} {
		port := freePort()
		if name == "nobody" {
			world.name(name, port)
		} else {
			bytes := binary.BigEndian.AppendUint16([]byte{127, 0, 0, 1}, uint16(port))
			world.names = append(world.names, "$"+name+":", fromBytes(bytes), "$"+name, strconv.Itoa(port))
		}
	}
	return world, nil
}

func (world *world) name(name string, port int) {
	bytes := binary.BigEndian.AppendUint16([]byte{127, 0, 0, 1}, uint16(port))
	world.names = append(world.names,
		"$"+name+"::", fromBytes(bytes[4:]), "$"+name+":", fromBytes(bytes), "$"+name, fmt.Sprintf("127.0.0.1:%d", port),
		"%"+name, strconv.Itoa(port))
}

func (world *world) fill(text string) string {
	return strings.NewReplacer(world.names...).Replace(text)
}

// hide puts the names back.
func (world *world) hide(text string) string {
	pairs := make([]string, len(world.names))
	for index := 0; index < len(pairs); index += 2 {
		pairs[index], pairs[index+1] = world.names[index+1], world.names[index]
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

func (world *world) close() {
	for _, listener := range world.listeners {
		_ = listener.Close()
	}
}

func fromBytes(bytes []byte) string {
	runes := make([]rune, len(bytes))
	for index, one := range bytes {
		runes[index] = rune(one)
	}
	return string(runes)
}

func toBytes(text string) []byte {
	var bytes []byte
	for _, one := range text {
		bytes = append(bytes, byte(one))
	}
	return bytes
}

func echo(conn net.Conn) {
	defer conn.Close()
	_, _ = io.Copy(conn, conn)
}

type head struct {
	line   string
	fields []string
}

func readHead(reader *bufio.Reader) (head, error) {
	var head head
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return head, err
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case line == "":
			slices.Sort(head.fields)
			return head, nil
		case head.line == "":
			head.line = line
		default:
			name, value, _ := strings.Cut(line, ":")
			head.fields = append(head.fields, strings.ToLower(name)+": "+strings.TrimSpace(value))
		}
	}
}

func (head head) get(name string) string {
	for _, field := range head.fields {
		if value, found := strings.CutPrefix(field, name+": "); found {
			return value
		}
	}
	return ""
}

func (head head) String() string {
	return strings.Join(append([]string{head.line}, head.fields...), " | ")
}

func readChunks(reader *bufio.Reader) (string, error) {
	body := ""
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return body, err
		}
		size, err := strconv.ParseInt(strings.TrimSpace(line), 16, 32)
		if err != nil {
			return body, err
		}
		bytes := make([]byte, size+2)
		if _, err := io.ReadFull(reader, bytes); err != nil {
			return body, err
		}
		if size == 0 {
			return body, nil
		}
		body += string(bytes[:size])
	}
}

// web answers by the path. It notes what it was asked, and on which connection.
func (world *world) web(conn net.Conn) {
	defer conn.Close()
	world.mutex.Lock()
	world.count++
	number := world.count
	world.mutex.Unlock()
	reader := bufio.NewReader(conn)
	for {
		head, err := readHead(reader)
		if err != nil {
			return
		}
		if strings.Contains(head.line, "/eager ") {
			// It has enough of it before the body is there.
			_, _ = io.WriteString(conn, "HTTP/1.1 413 Too Much\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			time.Sleep(200 * time.Millisecond)
			return
		}
		body := ""
		if length, err := strconv.Atoi(head.get("content-length")); err == nil {
			bytes := make([]byte, length)
			if _, err := io.ReadFull(reader, bytes); err != nil {
				return
			}
			body = string(bytes)
		} else if head.get("transfer-encoding") == "chunked" {
			if body, err = readChunks(reader); err != nil {
				return
			}
		}
		world.mutex.Lock()
		world.asked = append(world.asked, world.hide(fmt.Sprintf("#%d %s <%s>", number, head, body)))
		world.mutex.Unlock()
		_, path, _ := strings.Cut(head.line, " ")
		path, _, _ = strings.Cut(path, " ")
		path, _, _ = strings.Cut(strings.TrimPrefix(path, "/"), "?")
		ends := false
		if head.get("if-none-match") == `"1"` {
			_, _ = io.WriteString(conn, "HTTP/1.1 304 Not Modified\r\n\r\n")
			continue
		}
		answer := map[string]string{
			"":           "200 OK\r\nContent-Length: 5\r\nX-One: 1\r\nConnection: X-One\r\n\r\nhello",
			"empty":      "200 OK\r\nContent-Length: 0\r\n\r\n",
			"nothing":    "204 No Content\r\n\r\n",
			"chunks":     "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=y\r\n world\r\n0\r\n\r\n",
			"control":    "200 OK\r\nX-A: a\x01b\r\nContent-Length: 2\r\n\r\nok",
			"return":     "200 OK\r\nX-A: a\rX-B: b\r\nContent-Length: 2\r\n\r\nok",
			"both":       "200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
			"same":       "200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok",
			"trailer":    "200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n5\r\nhello\r\n0\r\nX-Sum: 7\r\n\r\n",
			"head":       "200 OK\r\nContent-Length: 5\r\n\r\n",
			"moved":      "302 Found\r\nLocation: http://server.example/\r\nContent-Length: 0\r\n\r\n",
			"early":      "103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
			"switch":     "101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n",
			"refuse":     "403 Forbidden\r\nContent-Length: 2\r\n\r\nno",
			"broken":     "2x0 what\r\n\r\n",
			"nonsense":   "",
			"bad-length": "200 OK\r\nContent-Length: x\r\n\r\n",
			"proxies": "200 OK\r\nETag: \"1\"\r\nSubscription-Userinfo: upload=1; download=2; total=3; expire=4\r\n" +
				"Content-Length: 102\r\n\r\nproxies:\n- {name: one, type: direct}\n" +
				"- {name: two, type: http, server: 127.0.0.1, port: 1, tfo: true}\n",
			"rules": "200 OK\r\nETag: \"1\"\r\nContent-Length: 33\r\n\r\npayload:\n- DOMAIN,listed.example\n",
		}
		text, found := answer[path]
		switch path {
		case "end":
			text, ends = "200 OK\r\n\r\nuntil the end", true
		case "last":
			text, ends = "200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nlast", true
		case "old":
			_, _ = io.WriteString(conn, "HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nold")
			return
		case "short":
			text, ends = "200 OK\r\nContent-Length: 50\r\n\r\nnot all", true
		case "hangup", "nonsense":
			return
		default:
			if !found {
				text = "404 Not Found\r\nContent-Length: 0\r\n\r\n"
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 "+text)
		if path == "switch" {
			_, _ = io.Copy(conn, reader)
			return
		}
		if ends {
			return
		}
	}
}

// play does what a script says. It gives what was read.
func (world *world) play(script [][]string) ([]string, error) {
	var conn net.Conn
	var reader *bufio.Reader
	var packets net.PacketConn
	var to net.Addr
	read := []string{}
	say := func(text string, err error) {
		var timeout net.Error
		switch {
		case errors.As(err, &timeout) && timeout.Timeout():
			text += "<waits>"
		case err != nil:
			text += "<ends>"
		}
		read = append(read, world.hide(text))
	}
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
		if packets != nil {
			_ = packets.Close()
		}
	}()
	for _, step := range script {
		argument := ""
		if len(step) > 1 {
			argument = world.fill(step[1])
		}
		if conn != nil {
			_ = conn.SetDeadline(time.Now().Add(patience))
		}
		var err error
		switch step[0] {
		case "open":
			if conn != nil {
				_ = conn.Close()
			}
			if conn, err = net.Dial("tcp4", "127.0.0.1:"+argument); err == nil {
				reader = bufio.NewReader(conn)
			}
		case "send":
			_, _ = conn.Write(toBytes(argument))
		case "shut":
			err = conn.(*net.TCPConn).CloseWrite()
		case "pause":
			time.Sleep(100 * time.Millisecond)
		case "read":
			count, _ := strconv.Atoi(argument)
			bytes := make([]byte, count)
			count, err := io.ReadFull(reader, bytes)
			say(fromBytes(bytes[:count]), err)
		case "head":
			head, err := readHead(reader)
			say(head.String(), err)
		case "chunks":
			body, err := readChunks(reader)
			say(body, err)
		case "rest":
			bytes, err := io.ReadAll(reader)
			if err == nil {
				err = io.EOF
			}
			say(fromBytes(bytes), err)
		case "api":
			read = append(read, world.api(step[1:]))
		case "feed", "socket":
			count, _ := strconv.Atoi(step[2])
			read = append(read, world.feed(append([]string{step[1]}, step[3:]...), count, step[0] == "socket"))
		case "ask", "ask-tcp":
			network := "udp"
			if step[0] == "ask-tcp" {
				network = "tcp"
			}
			read = append(read, world.ask(network, argument, step[2:]))
		case "packet":
			if packets == nil {
				if packets, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
					break
				}
			}
			if to, err = net.ResolveUDPAddr("udp4", "127.0.0.1:"+argument); err == nil {
				_, err = packets.WriteTo(toBytes(world.fill(step[2])), to)
			}
		case "answer":
			_ = packets.SetReadDeadline(time.Now().Add(patience / 7))
			bytes := make([]byte, 65535)
			count, _, err := packets.ReadFrom(bytes)
			say(fromBytes(bytes[:count]), err)
		default:
			err = fmt.Errorf("no such step: %s", step[0])
		}
		if err != nil {
			return read, err
		}
	}
	return read, nil
}
