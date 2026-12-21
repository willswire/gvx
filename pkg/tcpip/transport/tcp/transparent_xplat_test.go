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

package tcp_test

import (
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/waiter"
)

// A transparent socket binds to an address the stack does not own, as Istio
// ambient's ztunnel does to connect to a pod from the client's address.
func TestTransparentSocketBindsNonLocalAddress(t *testing.T) {
	s, _, _ := newLoopbackStack(t)
	client := tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 77, 0, 9})}

	ep, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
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
	if got, err := ep.GetLocalAddress(); err != nil || got.Addr != client.Addr || got.Port == 0 {
		t.Errorf("GetLocalAddress = (%+v, %v), want %s with a port", got, err, client.Addr)
	}
}
