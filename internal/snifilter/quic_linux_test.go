//go:build linux

package snifilter

import (
	"testing"

	"github.com/florianl/go-nfqueue/v2"
	"github.com/stretchr/testify/require"
)

// TestFilter_handlePacket_QUIC checks that a blocked QUIC Initial is dropped
// by the NFQUEUE callback and an allowed one is accepted.
func TestFilter_handlePacket_QUIC(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	t.Run("blocked", func(t *testing.T) {
		f := newTestFilter(t, &testQueryLog{})
		id := uint32(42)
		pkt := udpPacket4(buildTestInitial(t, dcid, 0, buildTestClientHello("ads.example.com")))
		setter := &testVerdictSetter{}

		require.Equal(t, 0, f.handlePacket(setter, nfqueue.Attribute{
			PacketID: &id,
			Payload:  &pkt,
		}))
		require.Equal(t, nfqueue.NfDrop, setter.verdict)
	})

	t.Run("allowed", func(t *testing.T) {
		f := newTestFilter(t, &testQueryLog{})
		id := uint32(43)
		pkt := udpPacket4(buildTestInitial(t, dcid, 0, buildTestClientHello("allowed.example.com")))
		setter := &testVerdictSetter{}

		require.Equal(t, 0, f.handlePacket(setter, nfqueue.Attribute{
			PacketID: &id,
			Payload:  &pkt,
		}))
		require.Equal(t, nfqueue.NfAccept, setter.verdict)
	})
}
