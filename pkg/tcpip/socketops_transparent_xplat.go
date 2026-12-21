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

package tcpip

// GetTransparent gets value for IP_TRANSPARENT and IPV6_TRANSPARENT.
//
// A transparent socket may bind to an address that no NIC owns, as Linux
// inet_bind() allows with inet->transparent. Istio ambient's ztunnel binds
// such sockets to the address of the original client, so that the application
// sees the client's address and not ztunnel's.
func (so *SocketOptions) GetTransparent() bool {
	return so.transparentEnabled.Load() != 0
}

// SetTransparent sets value for IP_TRANSPARENT and IPV6_TRANSPARENT.
func (so *SocketOptions) SetTransparent(v bool) {
	storeAtomicBool(&so.transparentEnabled, v)
}
