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

package ipv6

import "z.gfire.dev/gvx/pkg/tcpip/stack"

// loopbackPrerouting runs the iptables PREROUTING hook on a packet that this
// host sends to itself (see IPTables.CheckLoopbackPrerouting). Istio ambient
// depends on it: its mangle rule turns the mark of the packets that ztunnel
// sends to a pod into the mark of their connection, and the reply of the pod
// gets that mark back. It returns false when a rule drops the packet.
func (e *endpoint) loopbackPrerouting(pkt *stack.PacketBuffer) bool {
	pkt.InputNICID = e.nic.ID()
	if !e.protocol.stack.IPTables().CheckLoopbackPrerouting(pkt, e, e.nic.Name()) {
		e.stats.ip.IPTablesPreroutingDropped.Increment()
		return false
	}
	return true
}
