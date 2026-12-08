// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package main

import (
	"net"
	"testing"
)

// TestListenersDoNotUseMultipathTCP keeps Multipath TCP off on this program's
// listeners. From a go line of 1.24, Go listeners accept MPTCP by default; the
// `godebug multipathtcp=0` line in go.mod turns that off again, because the
// listener gains nothing from it and it widens the kernel surface it exposes.
func TestListenersDoNotUseMultipathTCP(t *testing.T) {
	var lc net.ListenConfig
	if lc.MultipathTCP() {
		t.Fatal("the default listener uses Multipath TCP; go.mod must carry `godebug multipathtcp=0`")
	}
}
