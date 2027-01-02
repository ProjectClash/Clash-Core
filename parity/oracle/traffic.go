package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	mihomolog "github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// TrafficCases is one file of what clients say to the core.
type TrafficCases struct {
	Cases map[string]TrafficCase `json:"cases"`
	// Tells is whether the answers say what the core has on its list once the script is over, and why it did not get to a
	// target.
	Tells bool `json:"tells,omitempty"`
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
	// What the servers of DNS and the one of VLESS were asked, in the order of the alphabet.
	Names []string `json:"names,omitempty"`
	Told
}

// Told is what a core says itself, in the order of the alphabet.
type Told struct {
	Connections []string `json:"connections,omitempty"`
	Errors      []string `json:"errors,omitempty"`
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
			answer, err := answerScript(held, cases.Tells)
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
	parsed, err := config.Parse([]byte(strings.TrimSuffix(text, "\x00")))
	if err != nil {
		return err
	}
	errors := watchErrors()
	executor.ApplyConfig(parsed, true)
	fmt.Println("ready")
	for {
		// Whoever asks sends a line.
		if _, err := input.ReadString('\n'); err != nil {
			return nil
		}
		text, err := json.Marshal(Told{Connections: listConnections(), Errors: errors()})
		if err != nil {
			return err
		}
		fmt.Printf("%s%s\n", toldMark, text)
	}
}

const toldMark = "told "

// watchErrors notes why targets are not reached from now on. Each is given once, as how often it is tried depends on time.
func watchErrors() func() []string {
	lines := mihomolog.Subscribe()
	var mutex sync.Mutex
	known := map[string]bool{}
	go func() {
		for line := range lines {
			if _, what, found := strings.Cut(line.Payload, "] dial "); found {
				mutex.Lock()
				known[what] = true
				mutex.Unlock()
			}
		}
	}()
	return func() []string {
		mutex.Lock()
		defer mutex.Unlock()
		return slices.Sorted(maps.Keys(known))
	}
}

func listConnections() []string {
	list := statistic.DefaultManager.Snapshot()
	up, down := int64(0), int64(0)
	lines := []string{}
	for _, one := range list.Connections {
		to := one.Metadata
		address := ""
		if to.DstIP.IsValid() {
			address = to.DstIP.String()
		}
		lines = append(lines, fmt.Sprintf("%s %s %s/%s:%d by %s rule %s(%s) up %d down %d", strings.ToUpper(to.Type.String()), to.NetWork, to.Host, address, to.DstPort,
			strings.Join(one.Chain, " < "), one.Rule, one.RulePayload, one.UploadTotal.Load(), one.DownloadTotal.Load()))
	}
	up, down = list.UploadTotal, list.DownloadTotal
	slices.Sort(lines)
	return append(lines, fmt.Sprintf("total up %d down %d", up, down))
}

func answerScript(held TrafficCase, tells bool) (answer TrafficAnswer, err error) {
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
	told := make(chan string, 1)
	go func() {
		for {
			line, err := lines.ReadString('\n')
			if text, found := strings.CutPrefix(line, toldMark); found {
				told <- text
			}
			if err != nil {
				close(told)
				return
			}
		}
	}()
	if strings.Contains(held.Profile, "$DNS") {
		waitForNames(world.fill("$DNS"))
	}
	answer.Read, err = world.play(held.Script, func() error {
		if !tells {
			return nil
		}
		time.Sleep(settling)
		if _, err := io.WriteString(input, "\n"); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(<-told), &answer.Told); err != nil {
			return err
		}
		for _, lines := range [][]string{answer.Connections, answer.Errors} {
			for index, line := range lines {
				lines[index] = world.hide(isSource.ReplaceAllString(line, "$1$$client -->"))
			}
			slices.Sort(lines)
		}
		return nil
	})
	time.Sleep(settling)
	world.mutex.Lock()
	defer world.mutex.Unlock()
	answer.Web = slices.Clone(world.asked)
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
	if err := world.serveVless(); err != nil {
		return nil, err
	}
	for _, name := range []string{"nobody", "MIXED", "HTTP", "SOCKS", "OTHER", "DNS"} {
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

// isSource finds where a client is in an error.
var isSource = regexp.MustCompile(`(^|[ )])127\.0\.0\.1:\d+ -->`)

// serveVless makes a server of VLESS with nothing around it. Whatever a target is called, it is on this machine. That others
// understand what is said there is compared elsewhere; here it is about what goes to which server, and when.
func (world *world) serveVless() error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	world.listeners = append(world.listeners, listener)
	world.name("vless", listener.Addr().(*net.TCPAddr).Port)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = world.vless(conn, bufio.NewReader(conn))
			}()
		}
	}()
	return nil
}

func (world *world) noteLookup(line string) {
	world.mutex.Lock()
	defer world.mutex.Unlock()
	world.lookups = append(world.lookups, line)
}

// vlessTarget reads a port and the address or name behind it.
func vlessTarget(reader io.Reader) (name string, port uint16, err error) {
	head := make([]byte, 3)
	if _, err = io.ReadFull(reader, head); err != nil {
		return
	}
	length := map[byte]int{1: 4, 3: 16}[head[2]]
	if head[2] == 2 {
		count := make([]byte, 1)
		if _, err = io.ReadFull(reader, count); err != nil {
			return
		}
		length = int(count[0])
	}
	address := make([]byte, length)
	if _, err = io.ReadFull(reader, address); err != nil {
		return
	}
	name = string(address)
	if head[2] != 2 {
		name = net.IP(address).String()
	}
	return name, binary.BigEndian.Uint16(head), nil
}

func (world *world) vless(conn net.Conn, reader *bufio.Reader) error {
	// The version, the user, how many additions there are, and what is asked for.
	head := make([]byte, 19)
	if _, err := io.ReadFull(reader, head); err != nil {
		return err
	}
	if head[18] == 1 {
		name, port, err := vlessTarget(reader)
		if err != nil {
			return err
		}
		world.noteLookup("vless/tcp " + name)
		target, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			return err
		}
		defer target.Close()
		if _, err := conn.Write([]byte{0, 0}); err != nil {
			return err
		}
		go func() {
			_, _ = io.Copy(target, reader)
			_ = target.(*net.TCPConn).CloseWrite()
		}()
		_, err = io.Copy(conn, target)
		return err
	}
	// Packets, each in a frame.
	if _, err := conn.Write([]byte{0, 0}); err != nil {
		return err
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer socket.Close()
	go func() {
		room := make([]byte, 65535)
		for {
			count, from, err := socket.ReadFromUDP(room)
			if err != nil {
				return
			}
			frame := binary.BigEndian.AppendUint16([]byte{0, 12, 0, 0, 2, 1, 2}, uint16(from.Port))
			frame = binary.BigEndian.AppendUint16(append(frame, 1, 127, 0, 0, 1), uint16(count))
			if _, err := conn.Write(append(frame, room[:count]...)); err != nil {
				return
			}
		}
	}()
	for {
		start := make([]byte, 7)
		if _, err := io.ReadFull(reader, start); err != nil {
			return err
		}
		name, port, err := vlessTarget(reader)
		if err != nil {
			return err
		}
		held := 7
		if strings.Contains(name, ":") {
			held = 19
		}
		// The first one has the number of the client behind its target, if that is known.
		more := make([]byte, int(binary.BigEndian.Uint16(start))-5-held)
		if _, err := io.ReadFull(reader, more); err != nil {
			return err
		}
		length := make([]byte, 2)
		if _, err := io.ReadFull(reader, length); err != nil {
			return err
		}
		packet := make([]byte, binary.BigEndian.Uint16(length))
		if _, err := io.ReadFull(reader, packet); err != nil {
			return err
		}
		if start[4] == 1 {
			line := "vless/udp " + name
			if len(more) > 0 {
				line += " numbered"
			}
			world.noteLookup(line)
		}
		_, _ = socket.WriteToUDP(packet, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	}
}

// play does what a script says, and calls `over` while the client is still there. It gives what was read.
func (world *world) play(script [][]string, over func() error) ([]string, error) {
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
	return read, over()
}
