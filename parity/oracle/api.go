package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	isID     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	isMoment = regexp.MustCompile(`^(\d{4})-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$`)
	isClock  = regexp.MustCompile(`^\d\d:\d\d:\d\d$`)
)

// steady puts a word in the place of what differs each time.
func steady(key string, value any) any {
	switch value := value.(type) {
	case map[string]any:
		// The usual one is there if the machine has an address of IPv6. The scripts are played as on one without.
		if all, ok := value["inet6-address"].([]any); ok && len(all) == 1 && all[0] == "fdfe:dcba:9876::1/126" {
			delete(value, "inet6-address")
		}
		for key, inner := range value {
			value[key] = steady(key, inner)
		}
	case []any:
		for index, inner := range value {
			value[index] = steady(key, inner)
		}
		if key == "connections" {
			// They are on the list in no order.
			slices.SortFunc(value, func(one, other any) int {
				first, _ := json.Marshal(one)
				second, _ := json.Marshal(other)
				return bytes.Compare(first, second)
			})
		}
	case string:
		switch {
		case isID.MatchString(value):
			return "<id>"
		case isClock.MatchString(value):
			return "<time>"
		case key == "sourcePort":
			return "<port>"
		case isMoment.MatchString(value):
			switch year := value[:4]; year {
			case "0001", "1970":
				return "<" + year + ">"
			}
			return "<time>"
		}
	case float64:
		switch {
		case key == "memory", (key == "delay" || key == "inuse") && value > 0:
			return "<some>"
		}
	}
	return value
}

// inOrder writes JSON with its keys in order. What is no JSON stays as it is.
func inOrder(path string, body []byte) string {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&value); err != nil || decoder.More() {
		return string(body)
	}
	if fields, ok := value.(map[string]any); ok && strings.Contains(path, "/delay") {
		// The answer to a test names proxies and their delays.
		for name, inner := range fields {
			fields[name] = steady("delay", inner)
		}
	}
	value = steady("", value)
	if fields, ok := value.(map[string]any); ok && strings.HasPrefix(path, "/group") {
		// They come in another order each time.
		if all, ok := fields["proxies"].([]any); ok {
			slices.SortFunc(all, func(one, other any) int {
				return strings.Compare(one.(map[string]any)["name"].(string), other.(map[string]any)["name"].(string))
			})
		}
	}
	buffer := &bytes.Buffer{}
	encoder := json.NewEncoder(buffer)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
	return strings.TrimSpace(buffer.String())
}

// call opens a connection to the API and sends a request: "GET /path", a body, and more fields.
func (world *world) call(step []string) (net.Conn, *bufio.Reader, head, string, error) {
	var head head
	method, path, _ := strings.Cut(world.fill(step[0]), " ")
	// The API opens a moment after the rest.
	var conn net.Conn
	var err error
	for range 100 {
		if conn, err = net.Dial("tcp4", "127.0.0.1:"+world.fill("$API")); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		return nil, nil, head, path, err
	}
	_ = conn.SetDeadline(time.Now().Add(patience))
	body := ""
	if len(step) > 1 {
		body = world.fill(step[1])
	}
	request := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: api\r\n", method, path)
	if body != "" {
		request += fmt.Sprintf("Content-Length: %d\r\n", len(body))
	}
	if len(step) > 2 {
		for _, field := range step[2:] {
			request += field + "\r\n"
		}
	}
	if _, err := io.WriteString(conn, request+"\r\n"+body); err != nil {
		return conn, nil, head, path, err
	}
	reader := bufio.NewReader(conn)
	head, err = readHead(reader)
	return conn, reader, head, path, err
}

// about shows a head without what differs each time.
func about(head head) string {
	fields := slices.DeleteFunc(slices.Clone(head.fields), func(field string) bool {
		return strings.HasPrefix(field, "date: ") || strings.HasPrefix(field, "content-length: ") ||
			strings.HasPrefix(field, "last-modified: ") || field == "transfer-encoding: chunked"
	})
	return strings.Join(append([]string{strings.TrimPrefix(head.line, "HTTP/1.1 ")}, fields...), " | ")
}

// settled shows what the web servers were asked by a core with an API: tests go on beside, so that no order is right.
func settled(asked []string) []string {
	for index, line := range asked {
		_, asked[index], _ = strings.Cut(line, " ")
	}
	slices.Sort(asked)
	return asked
}

// api asks once and shows the whole answer.
func (world *world) api(step []string) string {
	conn, reader, head, path, err := world.call(step)
	if conn != nil {
		defer conn.Close()
	}
	if err != nil {
		return "<ends>"
	}
	var body []byte
	switch {
	case strings.HasPrefix(step[0], "HEAD ") || strings.Contains(head.line, " 204 "):
	case head.get("transfer-encoding") == "chunked":
		text, _ := readChunks(reader)
		body = []byte(text)
	default:
		length, _ := strconv.Atoi(head.get("content-length"))
		body = make([]byte, length)
		_, _ = io.ReadFull(reader, body)
	}
	return world.hide(about(head) + " | " + inOrder(path, body))
}

// feed listens for so many lines, or frames of a WebSocket.
func (world *world) feed(step []string, count int, isSocket bool) string {
	fields := step[1:]
	if isSocket {
		fields = append([]string{
			"Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13",
			"Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==",
		}, fields...)
	}
	step = append([]string{"GET " + step[0], ""}, fields...)
	conn, reader, head, path, err := world.call(step)
	if conn != nil {
		defer conn.Close()
	}
	if err != nil {
		return "<ends>"
	}
	lines := []string{about(head)}
	for range count {
		var piece []byte
		if isSocket {
			piece, err = readFrame(reader)
		} else {
			piece, err = readChunk(reader)
		}
		if err != nil {
			lines = append(lines, "<ends>")
			break
		}
		lines = append(lines, inOrder(path, piece))
	}
	return world.hide(strings.Join(lines, " | "))
}

func readChunk(reader *bufio.Reader) ([]byte, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	size, err := strconv.ParseInt(strings.TrimSpace(line), 16, 32)
	if err != nil {
		return nil, err
	}
	piece := make([]byte, size+2)
	_, err = io.ReadFull(reader, piece)
	return piece[:size], err
}

func readFrame(reader *bufio.Reader) ([]byte, error) {
	var start [2]byte
	if _, err := io.ReadFull(reader, start[:]); err != nil {
		return nil, err
	}
	length := uint64(start[1])
	switch length {
	case 126:
		var long uint16
		if err := binary.Read(reader, binary.BigEndian, &long); err != nil {
			return nil, err
		}
		length = uint64(long)
	case 127:
		if err := binary.Read(reader, binary.BigEndian, &length); err != nil {
			return nil, err
		}
	}
	if start[0] != 0x81 {
		return nil, http.ErrNotSupported
	}
	piece := make([]byte, length)
	_, err := io.ReadFull(reader, piece)
	return piece, err
}
