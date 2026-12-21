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

package stack

// CheckLoopbackPrerouting runs PREROUTING on a packet that this host sends to
// itself, as Linux does for every packet that lo receives. It returns false
// when a rule drops the packet.
//
// The packet keeps the connection that OUTPUT found for it, as a looped skb
// keeps its conntrack entry and nf_conntrack_in() tracks nothing for it. A
// packet that the loopback NIC hands back passed POSTROUTING, which let go of
// the connection, so the connection is looked up again, but never created: a
// new entry for a packet whose destination OUTPUT rewrote, such as a service
// address that kube-proxy turns into an address of this host, would track it
// as a second connection, and its reply would miss the reverse NAT. The nat
// table does nothing for the packet, because the NAT of its connection
// happened in OUTPUT, so only the raw and mangle tables run.
func (it *IPTables) CheckLoopbackPrerouting(pkt *PacketBuffer, addressEP AddressableEndpoint, inNicName string) bool {
	tables := [...]checkTable{
		{fn: check, tableID: RawID},
		{fn: check, tableID: MangleID},
	}
	if it.shouldSkipOrPopulateTables(tables[:], pkt) {
		return true
	}
	if pkt.tuple == nil {
		if tid, res := getTupleID(pkt); res != getTupleIDNotOK {
			pkt.tuple = it.connections.connForTID(tid)
		}
	}
	for _, table := range tables {
		if !table.fn(it, table.table, Prerouting, pkt, nil /* route */, addressEP, inNicName, "" /* outNicName */) {
			return false
		}
	}
	return true
}
