package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
)

// A server of Shadowsocks for the scripts, with the cipher that leaves everything as it is. How the others encrypt is
// compared elsewhere; here it is about what goes to which server, and when. Whatever the target is called, it is on
// this machine.

// shadowTarget reads the address in front of what a client sends.
func shadowTarget(read func(count int) ([]byte, error)) (name string, port uint16, err error) {
	kind, err := read(1)
	if err != nil {
		return "", 0, err
	}
	length := map[byte]int{1: 4, 4: 16}[kind[0]]
	if kind[0] == 3 {
		count, err := read(1)
		if err != nil {
			return "", 0, err
		}
		length = int(count[0])
	}
	if length == 0 {
		return "", 0, fmt.Errorf("kind of address %d", kind[0])
	}
	address, err := read(length)
	if err != nil {
		return "", 0, err
	}
	name = string(address)
	if kind[0] != 3 {
		ip, _ := netip.AddrFromSlice(address)
		name = ip.String()
	}
	bytes, err := read(2)
	if err != nil {
		return "", 0, err
	}
	return name, binary.BigEndian.Uint16(bytes), nil
}

func (world *world) noteShadow(network, name string, port uint16) {
	world.mutex.Lock()
	defer world.mutex.Unlock()
	line := world.hide("shadow/" + network + " " + net.JoinHostPort(name, strconv.Itoa(int(port))))
	world.asked = append(world.asked, line)
}

func (world *world) shadow(conn net.Conn) {
	defer conn.Close()
	name, port, err := shadowTarget(func(count int) ([]byte, error) {
		bytes := make([]byte, count)
		_, err := io.ReadFull(conn, bytes)
		return bytes, err
	})
	if err != nil {
		return
	}
	world.noteShadow("tcp", name, port)
	target, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return
	}
	defer target.Close()
	go func() {
		_, _ = io.Copy(target, conn)
		_ = target.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(conn, target)
}

func (world *world) shadowPackets(packets net.PacketConn) {
	buffer := make([]byte, 65535)
	ways := map[string]net.PacketConn{}
	defer func() {
		for _, way := range ways {
			_ = way.Close()
		}
	}()
	for {
		count, from, err := packets.ReadFrom(buffer)
		if err != nil {
			return
		}
		rest := buffer[:count]
		name, port, err := shadowTarget(func(count int) ([]byte, error) {
			if len(rest) < count {
				return nil, io.ErrUnexpectedEOF
			}
			bytes := rest[:count]
			rest = rest[count:]
			return bytes, nil
		})
		if err != nil {
			continue
		}
		world.noteShadow("udp", name, port)
		way := ways[from.String()]
		if way == nil {
			if way, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
				continue
			}
			ways[from.String()] = way
			go func() {
				answer := make([]byte, 65535)
				for {
					count, source, err := way.ReadFrom(answer)
					if err != nil {
						return
					}
					head := append([]byte{1}, source.(*net.UDPAddr).IP.To4()...)
					head = binary.BigEndian.AppendUint16(head, uint16(source.(*net.UDPAddr).Port))
					_, _ = packets.WriteTo(append(head, answer[:count]...), from)
				}
			}()
		}
		_, _ = way.WriteTo(rest, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	}
}

func (world *world) serveShadow() error {
	for {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		packets, err := net.ListenPacket("udp4", listener.Addr().String())
		if err != nil {
			// Someone else has the other side.
			_ = listener.Close()
			continue
		}
		world.listeners = append(world.listeners, listener, packets)
		world.name("shadow", listener.Addr().(*net.TCPAddr).Port)
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go world.shadow(conn)
			}
		}()
		go world.shadowPackets(packets)
		return nil
	}
}
