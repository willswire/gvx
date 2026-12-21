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

package netstack

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/marshal"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/syserr"
)

// setSockOptTransparent sets IP_TRANSPARENT or IPV6_TRANSPARENT as
// do_ip_setsockopt() and do_ipv6_setsockopt() do: turning it on needs
// CAP_NET_RAW or CAP_NET_ADMIN in the user namespace of the network namespace,
// and turning it off needs neither.
func setSockOptTransparent(t *kernel.Task, ep commonEndpoint, optVal []byte) *syserr.Error {
	v, err := parseIntOrChar(optVal)
	if err != nil {
		return err
	}
	if v != 0 {
		ns := t.NetworkNamespace().UserNamespace()
		if !t.HasCapabilityIn(linux.CAP_NET_RAW, ns) && !t.HasCapabilityIn(linux.CAP_NET_ADMIN, ns) {
			return syserr.ErrNotPermitted
		}
	}
	ep.SocketOptions().SetTransparent(v != 0)
	return nil
}

// getSockOptTransparent returns IP_TRANSPARENT or IPV6_TRANSPARENT.
func getSockOptTransparent(ep commonEndpoint, outLen int) (marshal.Marshallable, *syserr.Error) {
	if outLen < sizeOfInt32 {
		return nil, syserr.ErrInvalidArgument
	}
	v := primitive.Int32(boolToInt32(ep.SocketOptions().GetTransparent()))
	return &v, nil
}
