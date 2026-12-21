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

package udp_test

import (
	"net/netip"
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/waiter"
)

// A transparent UDP socket binds to an address the stack does not own.
func TestTransparentSocketBindsNonLocalAddress(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	if err := s.CreateNIC(1, loopback.New()); err != nil {
		t.Fatalf("CreateNIC: %s", err)
	}
	local := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 32)}
	if err := s.AddProtocolAddress(1, local, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %s", err)
	}
	client := tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 77, 0, 9}), Port: 15008}

	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	defer ep.Close()
	if err := ep.Bind(client); err == nil {
		t.Fatalf("Bind(%s) without IP_TRANSPARENT succeeded, want ErrBadLocalAddress", client.Addr)
	}
	ep.SocketOptions().SetTransparent(true)
	if err := ep.Bind(client); err != nil {
		t.Fatalf("Bind(%s) with IP_TRANSPARENT: %s", client.Addr, err)
	}
	if got, err := ep.GetLocalAddress(); err != nil || got != client {
		t.Errorf("GetLocalAddress = (%+v, %v), want %+v", got, err, client)
	}
}
