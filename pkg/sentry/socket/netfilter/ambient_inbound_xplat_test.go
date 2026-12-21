// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package netfilter

import (
	"net/netip"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/waiter"
)

// Istio ambient's in-pod inbound path (istio cni/pkg/iptables): ztunnel
// connects to the app from the address of the client, and the reply of the app
// comes back to ztunnel by its mark.
const (
	ambientZtunnelMark = 0x539
	ambientConnMark    = 0x111
	ambientMask        = 0xfff
	ambientTable       = 100
)

var (
	ambientPodIP    = tcpip.AddrFrom4([4]byte{10, 99, 0, 2})
	ambientClientIP = tcpip.AddrFrom4([4]byte{10, 77, 0, 9})
)

// newAmbientPodStack returns the network namespace of an ambient pod: lo,
// eth0 with the pod address and a default route, the mangle rules
//
//	-A PREROUTING -m mark --mark 0x539/0xfff -j CONNMARK --set-xmark 0x111/0xfff
//	-A OUTPUT -m connmark --mark 0x111/0xfff -j CONNMARK --restore-mark
//
// and, when withLocalRoute, the policy routing
//
//	ip rule add fwmark 0x111/0xfff pref 32764 lookup 100
//	ip route add local 0.0.0.0/0 dev lo table 100
//
// The channel endpoint of eth0 holds what leaves the pod.
func newAmbientPodStack(t *testing.T, withLocalRoute bool) (*stack.Stack, *channel.Endpoint) {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		HandleLocal:        true,
	})
	t.Cleanup(s.Close)
	const lo, eth0 = 1, 2
	if err := s.CreateNICWithOptions(lo, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
		t.Fatalf("CreateNIC lo: %v", err)
	}
	wire := channel.New(16, 1500, "")
	if err := s.CreateNICWithOptions(eth0, wire, stack.NICOptions{Name: "eth0"}); err != nil {
		t.Fatalf("CreateNIC eth0: %v", err)
	}
	for _, a := range []struct {
		nic  tcpip.NICID
		addr tcpip.AddressWithPrefix
	}{
		{lo, netip.PrefixFrom(tcpip.AddrFrom4([4]byte{127, 0, 0, 1}), 8)},
		{eth0, netip.PrefixFrom(ambientPodIP, 24)},
	} {
		if err := s.AddProtocolAddress(a.nic, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: a.addr}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress %s: %v", a.addr, err)
		}
	}
	podSubnet := netip.PrefixFrom(ambientPodIP, 24).Masked()
	anySubnet := netip.PrefixFrom(tcpip.AddrFrom4([4]byte{}), 0).Masked()
	s.AddRoute(tcpip.Route{Destination: podSubnet, NIC: eth0})
	s.AddRoute(tcpip.Route{Destination: anySubnet, Gateway: tcpip.AddrFrom4([4]byte{10, 99, 0, 1}), NIC: eth0})
	if withLocalRoute {
		s.AddRoute(tcpip.Route{Destination: anySubnet, NIC: lo, RouteAttrs: tcpip.RouteAttrs{Table: ambientTable, Type: tcpip.RouteTypeLocal}})
		rule := stack.PolicyRule{Priority: 32764, Action: stack.RuleActionToTable, Table: ambientTable, Mark: ambientConnMark, MarkMask: ambientMask, SuppressPrefixLen: -1}
		if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); err != nil {
			t.Fatalf("AddRule: %v", err)
		}
	}

	it := s.IPTables()
	mangle := it.GetTable(stack.MangleID, false)
	mangle = insertChainRules(mangle, stack.Prerouting, []stack.Rule{{
		Filter:   stack.EmptyFilter4(),
		Matchers: []stack.Matcher{NewMarkMatcher(ambientZtunnelMark, ambientMask, false)},
		Target:   &connmarkTarget{rev: connmarkTargetRevision1, networkProtocol: ipv4.ProtocolNumber, ctmark: ambientConnMark, ctmask: ambientMask, mode: connmarkModeSet},
	}})
	mangle = insertChainRules(mangle, stack.Output, []stack.Rule{{
		Filter:   stack.EmptyFilter4(),
		Matchers: []stack.Matcher{NewConnmarkMatcher(ambientConnMark, ambientMask, false)},
		Target:   &connmarkTarget{rev: connmarkTargetRevision1, networkProtocol: ipv4.ProtocolNumber, ctmask: 0xffffffff, nfmask: 0xffffffff, mode: connmarkModeRestore},
	}})
	it.ForceReplaceTable(stack.MangleID, mangle, false)
	return s, wire
}

// connectTransparent connects from the address of the client to the app on
// the pod address, as ztunnel does, and returns the error of the connect and
// the address of the peer that the app accepted.
func connectTransparent(t *testing.T, s *stack.Stack) (tcpip.Error, tcpip.Address) {
	t.Helper()
	const port = 8080
	lwq := new(waiter.Queue)
	l, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, lwq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	t.Cleanup(l.Close)
	if err := l.Bind(tcpip.FullAddress{Addr: ambientPodIP, Port: port}); err != nil {
		t.Fatalf("Bind(app): %s", err)
	}
	if err := l.Listen(1); err != nil {
		t.Fatalf("Listen: %s", err)
	}
	le, lch := waiter.NewChannelEntry(waiter.ReadableEvents)
	lwq.EventRegister(&le)
	defer lwq.EventUnregister(&le)

	zwq := new(waiter.Queue)
	z, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, zwq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	t.Cleanup(z.Close)
	z.SocketOptions().SetTransparent(true)
	z.SocketOptions().SetMark(ambientZtunnelMark)
	if err := z.Bind(tcpip.FullAddress{Addr: ambientClientIP}); err != nil {
		t.Fatalf("Bind(ztunnel, %s): %s", ambientClientIP, err)
	}
	we, ch := waiter.NewChannelEntry(waiter.WritableEvents)
	zwq.EventRegister(&we)
	defer zwq.EventUnregister(&we)
	if err := z.Connect(tcpip.FullAddress{Addr: ambientPodIP, Port: port}); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			return err, tcpip.Address{}
		}
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			return &tcpip.ErrTimeout{}, tcpip.Address{}
		}
		if err := z.LastError(); err != nil {
			return err, tcpip.Address{}
		}
	}
	// The listener may queue the connection after the connect completes.
	var peer tcpip.FullAddress
	_, _, aerr := l.Accept(&peer)
	if _, ok := aerr.(*tcpip.ErrWouldBlock); ok {
		select {
		case <-lch:
		case <-time.After(3 * time.Second):
			return &tcpip.ErrTimeout{}, tcpip.Address{}
		}
		_, _, aerr = l.Accept(&peer)
	}
	if aerr != nil {
		return aerr, tcpip.Address{}
	}
	return nil, peer.Addr
}

func TestAmbientInboundReachesTheAppFromTheClientAddress(t *testing.T) {
	s, wire := newAmbientPodStack(t, true /* withLocalRoute */)
	err, peer := connectTransparent(t, s)
	if err != nil {
		t.Fatalf("transparent connect: %s", err)
	}
	if peer != ambientClientIP {
		t.Errorf("app accepted %s, want %s", peer, ambientClientIP)
	}
	if n := wire.Drain(); n != 0 {
		t.Errorf("%d packets left the pod through eth0, want 0", n)
	}
}

// Without the local route, the reply of the app follows the default route out
// of the pod, as on Linux, and the connect does not complete.
func TestAmbientInboundNeedsTheLocalRoute(t *testing.T) {
	s, wire := newAmbientPodStack(t, false /* withLocalRoute */)
	if err, _ := connectTransparent(t, s); err == nil {
		t.Fatal("transparent connect succeeded without the local route")
	}
	if n := wire.Drain(); n == 0 {
		t.Error("no reply left the pod through eth0")
	}
}

// A connection to a service address that OUTPUT turns into an address of this
// host, as kube-proxy does for the API server, still works when PREROUTING
// has rules for looped packets: the looped packet keeps its connection, so the
// reply gets the service address back.
func TestLoopedPacketKeepsItsConnection(t *testing.T) {
	s, _ := newAmbientPodStack(t, true /* withLocalRoute */)
	service := tcpip.AddrFrom4([4]byte{10, 43, 0, 1})
	const servicePort, backendPort = 443, 6443

	it := s.IPTables()
	filter := stack.EmptyFilter4()
	filter.Dst, filter.DstMask = service, tcpip.AddrFrom4([4]byte{255, 255, 255, 255})
	nat := insertChainRules(it.GetTable(stack.NATID, false), stack.Output, []stack.Rule{{
		Filter: filter,
		Target: &stack.DNATTarget{Addr: ambientPodIP, Port: backendPort, NetworkProtocol: ipv4.ProtocolNumber, ChangeAddress: true, ChangePort: true},
	}})
	it.ForceReplaceTable(stack.NATID, nat, false)

	l, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	defer l.Close()
	if err := l.Bind(tcpip.FullAddress{Addr: ambientPodIP, Port: backendPort}); err != nil {
		t.Fatalf("Bind: %s", err)
	}
	if err := l.Listen(1); err != nil {
		t.Fatalf("Listen: %s", err)
	}

	wq := new(waiter.Queue)
	c, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	defer c.Close()
	we, ch := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&we)
	defer wq.EventUnregister(&we)
	if err := c.Connect(tcpip.FullAddress{Addr: service, Port: servicePort}); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			t.Fatalf("Connect: %s", err)
		}
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatal("connect to the service address timed out")
		}
		if err := c.LastError(); err != nil {
			t.Fatalf("connect to the service address: %s", err)
		}
	}
	if got, err := c.GetRemoteAddress(); err != nil || got.Addr != service || got.Port != servicePort {
		t.Errorf("GetRemoteAddress = (%+v, %v), want %s:%d", got, err, service, servicePort)
	}
}

// ztunnel listens for the outbound traffic of the pod on a dual-stack socket,
// [::]:15001, to which nat OUTPUT redirects it, and asks SOL_IP
// SO_ORIGINAL_DST where the app was going. The redirected IPv4 connection
// arrives on the IPv6 socket, as on Linux.
func TestRedirectedConnectionOnADualStackListenerHasItsOriginalDst(t *testing.T) {
	s, _ := newAmbientPodStack(t, false /* withLocalRoute */)
	service := tcpip.AddrFrom4([4]byte{10, 43, 0, 1})
	const servicePort, ztunnelPort = 443, 15001

	it := s.IPTables()
	filter := stack.EmptyFilter4()
	filter.Dst, filter.DstMask = service, tcpip.AddrFrom4([4]byte{255, 255, 255, 255})
	nat := insertChainRules(it.GetTable(stack.NATID, false), stack.Output, []stack.Rule{{
		Filter: filter,
		Target: &stack.RedirectTarget{Port: ztunnelPort, NetworkProtocol: ipv4.ProtocolNumber},
	}})
	it.ForceReplaceTable(stack.NATID, nat, false)

	lwq := new(waiter.Queue)
	l, err := s.NewEndpoint(tcp.ProtocolNumber, ipv6.ProtocolNumber, lwq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	defer l.Close()
	le, lch := waiter.NewChannelEntry(waiter.ReadableEvents)
	lwq.EventRegister(&le)
	defer lwq.EventUnregister(&le)
	if err := l.Bind(tcpip.FullAddress{Port: ztunnelPort}); err != nil {
		t.Fatalf("Bind: %s", err)
	}
	if err := l.Listen(1); err != nil {
		t.Fatalf("Listen: %s", err)
	}

	wq := new(waiter.Queue)
	c, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	defer c.Close()
	we, ch := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&we)
	defer wq.EventUnregister(&we)
	if err := c.Connect(tcpip.FullAddress{Addr: service, Port: servicePort}); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			t.Fatalf("Connect: %s", err)
		}
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatal("connect to the service address timed out")
		}
		if err := c.LastError(); err != nil {
			t.Fatalf("connect to the service address: %s", err)
		}
	}

	a, _, err := l.Accept(nil)
	if _, ok := err.(*tcpip.ErrWouldBlock); ok {
		select {
		case <-lch:
		case <-time.After(3 * time.Second):
			t.Fatal("ztunnel did not get the redirected connection")
		}
		a, _, err = l.Accept(nil)
	}
	if err != nil {
		t.Fatalf("Accept: %s", err)
	}
	defer a.Close()
	var dst tcpip.OriginalDestinationOption
	if err := a.GetSockOpt(&dst); err != nil {
		t.Fatalf("GetSockOpt(OriginalDestinationOption): %s", err)
	}
	if dst.Addr != service || dst.Port != servicePort {
		t.Errorf("original destination = %s:%d, want %s:%d", dst.Addr, dst.Port, service, servicePort)
	}
}
