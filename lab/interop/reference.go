package main

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

type loopback struct {
	conn.Bind
	socket  *net.UDPConn
	checker *device.CookieChecker
}

func (b *loopback) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	s, e := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)))
	if e != nil {
		return nil, 0, e
	}
	b.socket = s
	return []conn.ReceiveFunc{func(p [][]byte, n []int, ep []conn.Endpoint) (int, error) {
		size, from, err := s.ReadFromUDPAddrPort(p[0])
		if err != nil {
			return 0, err
		}
		if b.checker != nil && size == 148 {
			msg := p[0][:size]
			src, err := from.MarshalBinary()
			must(err)
			if !b.checker.CheckMAC1(msg) {
				panic("invalid MAC1")
			}
			if !b.checker.CheckMAC2(msg, src) {
				challenge, err := b.checker.CreateReply(msg, binary.LittleEndian.Uint32(msg[4:8]), src)
				must(err)
				var wire bytes.Buffer
				must(binary.Write(&wire, binary.LittleEndian, challenge))
				_, err = s.WriteToUDPAddrPort(wire.Bytes(), from)
				must(err)
				return 0, nil
			}
			fmt.Println("reference: cookie MAC2 accepted")
		}
		n[0] = size
		ep[0], err = b.ParseEndpoint(from.String())
		return 1, err
	}}, s.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}
func (b *loopback) Send(p [][]byte, ep conn.Endpoint) error {
	dst, err := netip.ParseAddrPort(ep.DstToString())
	if err != nil {
		return err
	}
	if !dst.Addr().IsLoopback() {
		return fmt.Errorf("unexpected address")
	}
	for _, v := range p {
		if _, err = b.socket.WriteToUDPAddrPort(v, dst); err != nil {
			return err
		}
	}
	return nil
}
func (b *loopback) Close() error {
	if b.socket != nil {
		s := b.socket
		b.socket = nil
		return s.Close()
	}
	return nil
}
func (b *loopback) BatchSize() int { return 1 }
func must(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	if len(os.Args) != 2 && (len(os.Args) != 3 || (os.Args[2] != "psk" && os.Args[2] != "cookie")) {
		panic("usage: reference <Blood peer executable> [psk|cookie]")
	}
	t := tuntest.NewChannelTUN()
	b := &loopback{Bind: conn.NewStdNetBind()}
	d := device.NewDevice(t.TUN(), b, device.NewLogger(device.LogLevelError, "ref: "))
	defer d.Close()
	i := make([]byte, 32)
	r := make([]byte, 32)
	p := make([]byte, 32)
	for k := range i {
		i[k] = byte(k + 1)
		r[k] = byte(k + 33)
		p[k] = byte(k + 129)
	}
	key, e := ecdh.X25519().NewPrivateKey(i)
	must(e)
	psk := ""
	if len(os.Args) > 2 && os.Args[2] == "psk" {
		psk = fmt.Sprintf("preshared_key=%x\n", p)
	}
	if len(os.Args) > 2 && os.Args[2] == "cookie" {
		server, err := ecdh.X25519().NewPrivateKey(r)
		must(err)
		b.checker = new(device.CookieChecker)
		b.checker.Init(device.NoisePublicKey(server.PublicKey().Bytes()))
	}
	must(d.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\n%sallowed_ip=10.0.0.1/32\n", r, key.PublicKey().Bytes(), psk)))
	must(d.Up())
	args := []string{fmt.Sprint(b.socket.LocalAddr().(*net.UDPAddr).Port)}
	if psk != "" {
		args = append(args, "psk")
	}
	cmd := exec.Command(os.Args[1], args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	must(cmd.Start())
	defer cmd.Process.Kill()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.After(6 * time.Second)
	select {
	case data := <-t.Inbound:
		if len(data) != 20 || !bytes.Equal(data[12:20], []byte{10, 0, 0, 1, 10, 0, 0, 2}) {
			panic("invalid inner packet")
		}
		fmt.Println("reference: decrypted IPv4 packet from Blood")
		copy(data[12:20], []byte{10, 0, 0, 2, 10, 0, 0, 1})
		select {
		case t.Outbound <- data:
		case <-deadline:
			panic("reverse send timed out")
		}
	case e := <-done:
		panic(fmt.Sprintf("premature exit %v", e))
	case <-deadline:
		panic("no authenticated data")
	}
	select {
	case e := <-done:
		must(e)
	case <-deadline:
		panic("client timed out")
	}
	fmt.Println("reference: bidirectional packet exchange passed")
}
