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

package loopback_test

import (
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

type markRecorder struct{ marks []uint32 }

func (d *markRecorder) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.marks = append(d.marks, pkt.Mark)
}

func (*markRecorder) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

// A packet keeps its mark across the loopback device, as on Linux: Istio
// ambient marks the packets of ztunnel and the replies of the app and matches
// those marks when the packets come back in.
func TestWritePacketsKeepsTheMark(t *testing.T) {
	ep := loopback.New()
	d := &markRecorder{}
	ep.Attach(d)

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{1, 2, 3})})
	defer pkt.DecRef()
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	pkt.Mark = 0x539
	var pkts stack.PacketBufferList
	pkts.PushBack(pkt)
	if _, err := ep.WritePackets(pkts); err != nil {
		t.Fatalf("WritePackets: %s", err)
	}
	if len(d.marks) != 1 || d.marks[0] != 0x539 {
		t.Errorf("delivered marks = %#x, want [0x539]", d.marks)
	}
}
