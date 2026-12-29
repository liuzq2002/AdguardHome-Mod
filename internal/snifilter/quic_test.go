package snifilter

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

// buildTestClientHello returns a minimal TLS ClientHello carrying sni in the
// server_name extension.
func buildTestClientHello(sni string) (b []byte) {
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)

	entry := append([]byte{0x00, byte(len(sni) >> 8), byte(len(sni))}, sni...)
	sn := append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
	ext := append([]byte{0x00, 0x00, byte(len(sn) >> 8), byte(len(sn))}, sn...)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)

	return append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

// buildTestInitial builds a QUIC v1 Initial packet carrying the CRYPTO stream
// bytes data at offset in the CRYPTO stream.
func buildTestInitial(t *testing.T, dcid []byte, offset uint64, data []byte) []byte {
	t.Helper()

	const pnLen = 4

	initial := hkdfExtract(quicV1Salt, dcid)
	clientSecret := hkdfExpandLabel(initial, "client in", 32)
	key := hkdfExpandLabel(clientSecret, "quic key", 16)
	iv := hkdfExpandLabel(clientSecret, "quic iv", 12)
	hp := hkdfExpandLabel(clientSecret, "quic hp", 16)

	var frames []byte
	frames = append(frames, 0x06)
	frames = appendVarint(frames, offset)
	frames = appendVarint(frames, uint64(len(data)))
	frames = append(frames, data...)
	for len(frames) < 1163 {
		frames = append(frames, 0x00)
	}

	var hdr []byte
	hdr = append(hdr, 0xc0|byte(pnLen-1), 0x00, 0x00, 0x00, 0x01, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00, 0x00) // SCID length and token length
	length := pnLen + len(frames) + 16
	hdr = appendVarint(hdr, uint64(length))
	pnOffset := len(hdr)
	hdr = append(hdr, make([]byte, pnLen)...)

	nonce := make([]byte, 12)
	copy(nonce, iv)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	aead, err := cipher.NewGCM(block)
	require.NoError(t, err)
	sealed := aead.Seal(nil, nonce, frames, hdr)
	pkt := append(append([]byte{}, hdr...), sealed...)

	hpBlock, err := aes.NewCipher(hp)
	require.NoError(t, err)
	mask := make([]byte, 16)
	hpBlock.Encrypt(mask, pkt[pnOffset+4:pnOffset+4+16])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}

	return pkt
}

// appendVarint appends v as a QUIC variable-length integer.
func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(0x40|v>>8), byte(v))
	case v < 1<<30:
		return append(b, byte(0x80|v>>24), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(b, byte(0xc0|v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

func TestParseQUICInitialSNI(t *testing.T) {
	t.Parallel()

	dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	pkt := buildTestInitial(t, dcid, 0, buildTestClientHello("ads.example.com"))

	got, err := parseQUICInitialSNI(pkt)
	require.NoError(t, err)
	require.Equal(t, "ads.example.com", got)
}

func TestParseQUICInitialSNI_UpperCaseNormalized(t *testing.T) {
	t.Parallel()

	pkt := buildTestInitial(t, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 0, buildTestClientHello("ADS.Example.COM"))

	got, err := parseQUICInitialSNI(pkt)
	require.NoError(t, err)
	require.Equal(t, "ads.example.com", got)
}

func TestParseQUICInitialSNI_Rejects(t *testing.T) {
	t.Parallel()

	_, err := parseQUICInitialSNI(nil)
	require.Error(t, err)

	_, err = parseQUICInitialSNI([]byte{0xc0})
	require.Error(t, err)

	_, err = parseQUICInitialSNI([]byte{0x00, 0, 0, 0, 1})
	require.Error(t, err)

	pkt := buildTestInitial(t, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 0, buildTestClientHello("a.com"))
	pkt[4] = 0x02
	_, err = parseQUICInitialSNI(pkt)
	require.Error(t, err, "the unsupported version must not be guessed")

	pkt = buildTestInitial(t, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 0, buildTestClientHello("a.com"))
	pkt[len(pkt)-1] ^= 0xff
	_, err = parseQUICInitialSNI(pkt)
	require.Error(t, err, "tampered ciphertext must fail authentication")
}

func TestReadQUICVarint(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		in   []byte
		want uint64
		n    int
	}{
		{in: []byte{0x00}, want: 0, n: 1},
		{in: []byte{0x3f}, want: 63, n: 1},
		{in: []byte{0x40, 0x40}, want: 64, n: 2},
		{in: []byte{0x80, 0x00, 0x01, 0x00}, want: 256, n: 4},
	}

	for _, tc := range testCases {
		got, n, err := readVarint(tc.in)
		require.NoError(t, err)
		require.Equal(t, tc.want, got)
		require.Equal(t, tc.n, n)
	}
}

// udpPacket4 wraps payload in an IPv4/UDP packet addressed to 192.0.2.1:443.
func udpPacket4(payload []byte) []byte {
	const (
		ipv4Len = 20
		udpLen  = 8
	)

	total := ipv4Len + udpLen + len(payload)
	b := make([]byte, total)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(total))
	b[8] = 64
	b[9] = ipProtoUDP
	copy(b[12:16], []byte{10, 0, 0, 1})
	copy(b[16:20], []byte{192, 0, 2, 1})
	binary.BigEndian.PutUint16(b[20:22], 12345)
	binary.BigEndian.PutUint16(b[22:24], 443)
	binary.BigEndian.PutUint16(b[24:26], uint16(udpLen+len(payload)))
	copy(b[ipv4Len+udpLen:], payload)

	return b
}

func TestParseUDPPacket(t *testing.T) {
	t.Parallel()

	payload := []byte("hello")
	pkt := udpPacket4(payload)
	p := &packet{}
	err := parseUDPPacketInto(pkt, p)
	require.NoError(t, err)
	require.Equal(t, netip.MustParseAddrPort("10.0.0.1:12345"), p.src)
	require.Equal(t, netip.MustParseAddrPort("192.0.2.1:443"), p.dst)
	require.Equal(t, payload, p.payload)
	require.True(t, p.isUDP)
}

// TestFilter_inspectQUIC tests the verdict of a complete QUIC Initial packet.
func TestFilter_inspectQUIC(t *testing.T) {
	t.Parallel()

	f := newTestFilter(t, &testQueryLog{})
	src := netip.MustParseAddrPort("10.0.0.1:12345")
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	blocked := &packet{
		src:     src,
		dst:     dst,
		isUDP:   true,
		payload: buildTestInitial(t, dcid, 0, buildTestClientHello("ads.example.com")),
	}
	require.Equal(t, verdictDrop, f.inspectQUIC(blocked).verdict)
	// The verdict is stored in the shared flow table, so the next packet of
	// the same flow is dropped without another Initial decryption.
	require.Equal(t, verdictDrop, f.inspectQUIC(blocked).verdict)

	allowed := &packet{
		src:     netip.MustParseAddrPort("10.0.0.1:12346"),
		dst:     dst,
		isUDP:   true,
		payload: buildTestInitial(t, dcid, 0, buildTestClientHello("allowed.example.com")),
	}
	require.Equal(t, verdictAccept, f.inspectQUIC(allowed).verdict)
}

// TestFilter_inspectQUIC_splitHello tests the CRYPTO segments of a ClientHello
// that is split across two Initial packets.
func TestFilter_inspectQUIC_splitHello(t *testing.T) {
	t.Parallel()

	f := newTestFilter(t, &testQueryLog{})
	src := netip.MustParseAddrPort("10.0.0.1:12345")
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	hello := buildTestClientHello("ads.example.com")
	cut := len(hello) / 2

	first := &packet{
		src:     src,
		dst:     dst,
		isUDP:   true,
		payload: buildTestInitial(t, dcid, 0, hello[:cut]),
	}
	second := &packet{
		src:     src,
		dst:     dst,
		isUDP:   true,
		payload: buildTestInitial(t, dcid, uint64(cut), hello[cut:]),
	}

	require.Equal(t, verdictAccept, f.inspectQUIC(first).verdict)
	require.Equal(t, verdictDrop, f.inspectQUIC(second).verdict)
}
