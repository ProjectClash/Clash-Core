package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"

	D "github.com/miekg/dns"
)

// bothAt opens one port for packets and streams. Others may be quicker.
func bothAt() (packets net.PacketConn, listener net.Listener, port int, err error) {
	for range 20 {
		port = freePort()
		if packets, err = net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
			continue
		}
		if listener, err = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			return
		}
		_ = packets.Close()
	}
	return
}

// serveNames makes the servers of DNS. Each has a number, so that an answer tells who gave it.
func (world *world) serveNames() error {
	for number, name := range []string{"names", "others"} {
		packets, listener, port, err := bothAt()
		if err != nil {
			return err
		}
		world.listeners = append(world.listeners, packets, listener)
		world.name(name, port)
		serve := func(kind string, room int) D.HandlerFunc {
			return func(writer D.ResponseWriter, question *D.Msg) {
				if answer := world.look(question, name+"/"+kind, number+1); answer != nil {
					if room > 0 {
						answer.Truncate(room)
					}
					_ = writer.WriteMsg(answer)
				}
			}
		}
		go func() { _ = (&D.Server{PacketConn: packets, Handler: serve("udp", 512)}).ActivateAndServe() }()
		go func() { _ = (&D.Server{Listener: listener, Handler: serve("tcp", 0)}).ActivateAndServe() }()
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	about := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"server.example"}}
	certificate, err := x509.CreateCertificate(rand.Reader, about, about, key.Public(), key)
	if err != nil {
		return err
	}
	setup := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}}}

	listener, err := tls.Listen("tcp4", "127.0.0.1:0", setup)
	if err != nil {
		return err
	}
	world.listeners = append(world.listeners, listener)
	world.name("tls", listener.Addr().(*net.TCPAddr).Port)
	go func() {
		_ = (&D.Server{Listener: listener, Handler: D.HandlerFunc(func(writer D.ResponseWriter, question *D.Msg) {
			if answer := world.look(question, "tls", 3); answer != nil {
				_ = writer.WriteMsg(answer)
			}
		})}).ActivateAndServe()
	}()

	for number, name := range []string{"https", "plain"} {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		world.name(name, listener.Addr().(*net.TCPAddr).Port)
		server := &http.Server{TLSConfig: setup.Clone(), Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			packet, err := base64.RawURLEncoding.DecodeString(request.URL.Query().Get("dns"))
			question := new(D.Msg)
			if err != nil || question.Unpack(packet) != nil || request.URL.Path != "/dns-query" {
				http.NotFound(writer, request)
				return
			}
			from := fmt.Sprintf("%s/%d %s %s id=%d", name, request.ProtoMajor, request.Method, request.Header.Get("Accept"), question.Id)
			if answer := world.look(question, from, number+4); answer != nil {
				packet, _ := answer.Pack()
				writer.Header().Set("Content-Type", "application/dns-message")
				_, _ = writer.Write(packet)
			}
		})}
		world.listeners = append(world.listeners, server)
		if name == "https" {
			go func() { _ = server.ServeTLS(listener, "", "") }()
		} else {
			go func() { _ = server.Serve(listener) }()
		}
	}
	return nil
}

// look answers by the name. It notes what it was asked, and by whom.
func (world *world) look(question *D.Msg, from string, number int) *D.Msg {
	asked := question.Question[0]
	note := fmt.Sprintf("%s: %s %s", from, D.TypeToString[asked.Qtype], asked.Name)
	if own := question.IsEdns0(); own != nil {
		note += " own=" + hex.EncodeToString(dataOf(own))
	}
	world.mutex.Lock()
	world.lookups = append(world.lookups, note)
	world.mutex.Unlock()
	answer := new(D.Msg)
	answer.SetReply(question)
	answer.RecursionAvailable = true
	add := func(ttl int, kind, data string) {
		record, err := D.NewRR(fmt.Sprintf("%s %d IN %s %s", asked.Name, ttl, kind, data))
		if err != nil {
			panic(err)
		}
		answer.Answer = append(answer.Answer, record)
	}
	v4, v6 := asked.Qtype == D.TypeA, asked.Qtype == D.TypeAAAA
	name, _, _ := strings.Cut(strings.ToLower(asked.Name), ".")
	switch {
	case name == "which" && v4:
		add(60, "A", fmt.Sprintf("192.0.2.%d", number))
	case name == "moved" && v4 && number == 1:
		add(60, "A", "192.0.2.51")
	case name == "local" && v4, name == "moved" && v4:
		add(60, "A", "127.0.0.1")
	case name == "both" && v4:
		add(60, "A", "192.0.2.11")
		add(30, "A", "192.0.2.12")
	case name == "both" && v6:
		add(60, "AAAA", "2001:db8::11")
	case name == "six" && v6:
		add(60, "AAAA", "2001:db8::6")
	case name == "alias" && (v4 || v6):
		add(300, "CNAME", "local.example.")
		if v4 {
			record, _ := D.NewRR("local.example. 60 IN A 127.0.0.1")
			answer.Answer = append(answer.Answer, record)
		}
	case name == "none":
		answer.Rcode = D.RcodeNameError
		record, _ := D.NewRR("example. 90 IN SOA ns.example. me.example. 1 2 3 4 5")
		answer.Ns = append(answer.Ns, record)
	case name == "fails":
		answer.Rcode = D.RcodeServerFailure
	case name == "unwanted":
		answer.Rcode = D.RcodeRefused
	case name == "many" && v4:
		for last := range 60 {
			add(60, "A", fmt.Sprintf("198.51.100.%d", last))
		}
	case name == "short" && v4:
		add(1, "A", "192.0.2.21")
	case name == "zero" && v4:
		add(0, "A", "192.0.2.22")
	case name == "abroad" && v4 && number == 1:
		add(60, "A", "203.0.113.1")
	case name == "abroad" && v4:
		add(60, "A", "192.0.2.31")
	case name == "records" && asked.Qtype == D.TypeTXT:
		add(60, "TXT", `"hello" "you there"`)
	case name == "records" && asked.Qtype == D.TypeMX:
		add(60, "MX", "10 mail.example.")
	case name == "records" && asked.Qtype == D.TypeHTTPS:
		add(60, "HTTPS", "1 . alpn=h2,h3 ipv4hint=192.0.2.41 ipv6hint=2001:db8::41")
	case name == "silent":
		return nil
	}
	return answer
}

// dataOf gives the data of a record without any name that points elsewhere.
func dataOf(record D.RR) []byte {
	bytes := make([]byte, D.Len(record)+1)
	end, err := D.PackRR(record, bytes, 0, nil, false)
	if err != nil {
		return nil
	}
	header := D.Len(&D.RR_Header{Name: record.Header().Name})
	return bytes[header:end]
}

func showNames(message *D.Msg) string {
	bits := ""
	for _, bit := range []struct {
		name  string
		isSet bool
	}{{"qr", message.Response}, {"aa", message.Authoritative}, {"tc", message.Truncated}, {"rd", message.RecursionDesired}, {"ra", message.RecursionAvailable}, {"ad", message.AuthenticatedData}, {"cd", message.CheckingDisabled}} {
		if bit.isSet {
			bits += " " + bit.name
		}
	}
	text := fmt.Sprintf("code %d%s", message.Rcode, bits)
	for _, asked := range message.Question {
		text += fmt.Sprintf(" ? %s %d", asked.Name, asked.Qtype)
	}
	for _, part := range []struct {
		mark    string
		records []D.RR
	}{{"=", message.Answer}, {"^", message.Ns}, {"+", message.Extra}} {
		for _, record := range part.records {
			head := record.Header()
			text += fmt.Sprintf(" %s %s %d %d %d %s", part.mark, head.Name, head.Rrtype, head.Class, head.Ttl, hex.EncodeToString(dataOf(record)))
		}
	}
	return text
}

// ask sends one question to the core and shows the answer. What may follow the kind of record is `own`, with which the
// client says that it takes long answers.
func (world *world) ask(network string, port string, words []string) string {
	question := new(D.Msg)
	question.SetQuestion(words[0], D.StringToType[words[1]])
	question.Id = 4242
	for _, word := range words[2:] {
		switch word {
		case "own":
			question.SetEdns0(4096, false)
		case "secure":
			question.SetEdns0(4096, true)
		case "alone":
			question.RecursionDesired = false
		}
	}
	client := &D.Client{Net: network, Timeout: patience, UDPSize: 65535}
	answer, _, err := client.Exchange(question, "127.0.0.1:"+port)
	if err != nil {
		return "<no answer>"
	}
	return showNames(answer)
}

// waitForNames waits until the port for DNS is open. The reference opens it on the side.
func waitForNames(port string) {
	for range 100 {
		if conn, err := net.Dial("tcp4", "127.0.0.1:"+port); err == nil {
			_ = conn.Close()
			time.Sleep(50 * time.Millisecond)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
