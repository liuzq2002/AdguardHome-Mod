// Package snifilter, file quic.go: QUIC Initial SNI extraction.
//
// The QUIC parsing and CRYPTO-frame reassembly logic in this file is adapted
// from nora-adblock (github.com/ZhangAnAn0106/nora-adblock, GPL-3.0).  It is
// used here under the same GPL-3.0 license as the rest of this repository.
package snifilter

// QUIC（UDP/443）Initial 解析（1.4.0）。
//
// 目的：QUIC 模式 2 需要按域名判断，而 QUIC 的 SNI 只在 Initial 包的
// CRYPTO 帧里、且被加密。RFC 9001 §5.2 规定客户端 Initial 的密钥由
// 明文 DCID 与固定 salt 派生，所以服务端（和本模块）可以在不解密会话的
// 前提下看到 ClientHello 里的 SNI。
//
// 本文件只做纯函数解析：给一段 UDP 载荷，返回 SNI 与是否解析成功。
// 不碰 nfqueue / iptables，便于单元测试。

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sort"
)

// RFC 9001 §5.2 的 v1 salt。
var quicV1Salt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

// fix54r33: QUIC v2 (RFC 9369) salt/labels/version/type.
var quicV2Salt = []byte{
	0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
	0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
}

const quicV2Version = 0x6b3343cf

var (
	errQUICNotInitial  = errors.New("quic: not a long-header initial packet")
	errQUICShort       = errors.New("quic: packet too short")
	errQUICNoSNI       = errors.New("quic: no server_name in client hello")
	errQUICBadVersion  = errors.New("quic: unsupported version")
	errQUICDecryptFail = errors.New("quic: header protection / decrypt failed")
	// fix54r46: ECH extension (0xfe0d) in the ClientHello — the
	// outer SNI is only the public name; do not judge/learn it,
	// fall back to the IP verdict cache.
	errQUICECH = errors.New("quic: encrypted client hello")
)

// hmacSHA256 is HMAC-SHA256 over stack buffers (r47). The old
// hkdf helpers built a fresh hmac.New/sha256 digest per call —
// five derivations per Initial packet, ~30 of its 54 allocs.
// Keys here are <=32 bytes (salt 20, PRK/secret 32), so the
// key-hashing branch of RFC 2104 never triggers; it is kept for
// correctness anyway. Parts are concatenated into one stack
// buffer; every call site's total is well under its size.
func hmacSHA256(key []byte, parts ...[]byte) [32]byte {
	var k [64]byte
	if len(key) > 64 {
		sum := sha256.Sum256(key)
		copy(k[:], sum[:])
	} else {
		copy(k[:], key)
	}
	var buf [64 + 128]byte
	n := 0
	for i := range k {
		buf[n] = k[i] ^ 0x36
		n++
	}
	for _, p := range parts {
		n += copy(buf[n:], p)
	}
	inner := sha256.Sum256(buf[:n])
	n = 0
	for i := range k {
		buf[n] = k[i] ^ 0x5c
		n++
	}
	n += copy(buf[n:], inner[:])
	return sha256.Sum256(buf[:n])
}

// hkdfExtract 实现 HKDF-Extract（RFC 5869）。Go 1.23 标准库没有
// crypto/hkdf，且本模块离线构建，不引入 x/crypto。
func hkdfExtract(salt, ikm []byte) []byte {
	out := hmacSHA256(salt, ikm)
	return out[:]
}

// hkdfExpandLabelArr is hkdfExpandLabel returning a stack array
// (r47): parseOneInitial derives five secrets per packet and none
// of them needs to escape to the heap. length must be <= 32.
func hkdfExpandLabelArr(secret []byte, label string, length int) [32]byte {
	var info [2 + 1 + 6 + 16 + 1]byte
	binary.BigEndian.PutUint16(info[0:2], uint16(length))
	info[2] = byte(6 + len(label))
	copy(info[3:], "tls13 ")
	copy(info[9:], label)
	n := 9 + len(label)
	info[n] = 0
	// Single expand block (length <= 32): T(1) = HMAC(prk, info|0x01).
	return hmacSHA256(secret, info[:n+1], []byte{1})
}

// hkdfExpand 实现 HKDF-Expand（单块足够，输出 ≤ 32 字节）。
func hkdfExpand(prk, info []byte, n int) []byte {
	out := make([]byte, 0, n)
	var t []byte
	for i := byte(1); len(out) < n; i++ {
		sum := hmacSHA256(prk, t, info, []byte{i})
		t = sum[:]
		out = append(out, t...)
	}
	return out[:n]
}

// hkdfExpandLabel 是 TLS 1.3 的 HKDF-Expand-Label（RFC 8446 §7.1）。
// r47: info assembled in a stack buffer — no "tls13 "+label
// concatenation, no growing slice.
func hkdfExpandLabel(secret []byte, label string, length int) []byte {
	var info [2 + 1 + 6 + 16 + 1]byte
	binary.BigEndian.PutUint16(info[0:2], uint16(length))
	info[2] = byte(6 + len(label))
	copy(info[3:], "tls13 ")
	copy(info[9:], label)
	n := 9 + len(label)
	info[n] = 0 // 空 context
	return hkdfExpand(secret, info[:n+1], length)
}

// readVarint 读 QUIC 变长整数（RFC 9000 §16）。
func readVarint(b []byte) (uint64, int, error) {
	if len(b) < 1 {
		return 0, 0, errQUICShort
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, errQUICShort
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n, nil
}

// parseQUICInitialSNI 从一段 UDP 载荷里取出 QUIC Initial 的 SNI。
// fix54r37: coalesced datagram 里逐个包跳：首个非 Initial（0-RTT/
// Handshake）按其 length 字段跳过再找 Initial（旧代码 consumed=0
// 整包放弃，Initial 在后面也看不见）；多个 Initial 的 CRYPTO 段
// 合并后拼 ClientHello。
func parseQUICInitialSNI(pkt []byte) (string, error) {
	sni, _, err := parseQUICInitialCrypto(pkt)
	return sni, err
}

// parseQUICInitialCrypto 同 parseQUICInitialSNI，另返回本 datagram 里所有
// Initial 的 CRYPTO 段（offset->bytes），供跨包分片重组：ClientHello
// 被拆到两个 Initial 包时，单包都拼不全，合并段后才能判。
// err=errQUICNoSNI 且段非空 = hello 可能还没到全（或完整但无 SNI，
// 用 clientHelloComplete 区分）；err 为其它 = 没解出任何 Initial。
func parseQUICInitialCrypto(pkt []byte) (string, map[uint64][]byte, error) {
	sni, _, segs, err := parseQUICInitialCryptoAll(pkt)
	return sni, segs, err
}

// parseQUICInitialCryptoAll is parseQUICInitialCrypto plus additional
// distinct server_name candidates (r49, see parseTLSServerNamesState).
func parseQUICInitialCryptoAll(pkt []byte) (string, []string, map[uint64][]byte, error) {
	var segs map[uint64][]byte
	var lastErr error
	sawInitial := false
	for off := 0; off < len(pkt); {
		sni, extra, got, consumed, err := parseOneInitialAll(pkt[off:])
		if err == nil {
			return sni, extra, got, nil
		}
		if errors.Is(err, errQUICECH) { // fix54r46
			return sni, extra, got, errQUICECH
		}
		if got != nil {
			sawInitial = true
			if segs == nil {
				segs = make(map[uint64][]byte)
			}
			mergeCryptoSegs(segs, got) // r50 first-wins on overlap
		}
		lastErr = err
		if consumed <= 0 || off+consumed >= len(pkt) {
			break
		}
		off += consumed
	}
	if sawInitial {
		// 段合并后可能正好拼全（coalesced 双 Initial 各带一半）。
		sni, extra, err := sniCandidatesFromClientHello(assembleCrypto(segs, cryptoMaxEnd(segs)))
		if err == nil {
			return sni, extra, segs, nil
		}
		if errors.Is(err, errQUICECH) { // fix54r46
			return sni, extra, segs, errQUICECH
		}
		return "", nil, segs, errQUICNoSNI
	}
	if lastErr == nil {
		lastErr = errQUICShort
	}
	return "", nil, nil, lastErr
}

// quicDatagramKinds scans the long headers of a (possibly coalesced)
// datagram and reports whether it carries an Initial and/or a 0-RTT
// packet (r49). Header-only: no decryption, stops at the first
// short-header / unknown-version packet it cannot skip. handleQUIC
// uses it to (a) never serve an Initial from the flow cache — a new
// connection reusing the 5-tuple must be judged on its own SNI —
// and (b) spot standalone 0-RTT early data arriving before any
// Initial was judged.
func quicDatagramKinds(pkt []byte) (initial, zeroRTT bool) {
	for off := 0; off < len(pkt); {
		p := pkt[off:]
		if len(p) < 7 || p[0]&0xc0 != 0xc0 {
			return initial, zeroRTT
		}
		ver := binary.BigEndian.Uint32(p[1:5])
		if ver != 1 && ver != quicV2Version {
			return initial, zeroRTT
		}
		typ := (p[0] >> 4) & 0x03
		isInit, retry := quicIsInitial(ver, typ)
		if isInit {
			initial = true
		} else if !retry {
			// v1 type 1 = 0-RTT, v2 type 2 = 0-RTT; the other
			// non-Initial type is Handshake.
			if (ver == 1 && typ == 1) || (ver == quicV2Version && typ == 2) {
				zeroRTT = true
			}
		}
		consumed := skipLongHeader(p, retry)
		if isInit {
			// Initial length field sits after DCID/SCID/token;
			// skipLongHeader does not know the token. The
			// caller only needs "an Initial is present" plus
			// any 0-RTT before it, so stop here.
			return initial, zeroRTT
		}
		if consumed <= 0 || off+consumed >= len(pkt) {
			return initial, zeroRTT
		}
		off += consumed
	}
	return initial, zeroRTT
}

func cryptoMaxEnd(segs map[uint64][]byte) uint64 {
	var m uint64
	for off, seg := range segs {
		if off+uint64(len(seg)) > m {
			m = off + uint64(len(seg))
		}
	}
	return m
}

// clientHelloComplete reports whether the assembled CRYPTO prefix
// holds a whole ClientHello handshake message. Complete + no SNI =
// ECH/无 SNI 定论；incomplete = 分片还没到全，不能缓存放行。
func clientHelloComplete(b []byte) bool {
	if len(b) < 4 || b[0] != 0x01 {
		return false
	}
	total := 4 + (int(b[1])<<16 | int(b[2])<<8 | int(b[3]))
	return total <= 65536 && len(b) >= total
}

// quicPacketKind: 长包头类型映射（v1: 0=Initial 1=0-RTT
// 2=Handshake 3=Retry；v2 RFC9369: 1=Initial 2=0-RTT 3=Handshake
// 0=Retry）。
func quicIsInitial(ver uint32, typ byte) (initial, retry bool) {
	if ver == quicV2Version {
		return typ == 1, typ == 0
	}
	return typ == 0, typ == 3
}

// skipLongHeader 按长包头 length 字段算一个非 Initial 包的占用
// 字节数（0-RTT/Handshake 有 length，Retry 没有、占满剩余）。
// 算不出返回 0（调用方放弃整包）。
func skipLongHeader(pkt []byte, retry bool) int {
	if retry {
		return len(pkt)
	}
	if len(pkt) < 7 {
		return 0
	}
	dcidLen := int(pkt[5])
	if dcidLen > 20 || len(pkt) < 6+dcidLen+1 {
		return 0
	}
	p := 6 + dcidLen
	scidLen := int(pkt[p])
	p++
	if scidLen > 20 || len(pkt) < p+scidLen+1 {
		return 0
	}
	p += scidLen
	length, n, err := readVarint(pkt[p:])
	if err != nil {
		return 0
	}
	p += n
	if uint64(p)+length > uint64(len(pkt)) {
		return 0
	}
	return p + int(length)
}

func parseOneInitial(pkt []byte) (string, map[uint64][]byte, int, error) {
	sni, _, segs, consumed, err := parseOneInitialAll(pkt)
	return sni, segs, consumed, err
}

func parseOneInitialAll(pkt []byte) (string, []string, map[uint64][]byte, int, error) {
	if len(pkt) < 1 {
		return "", nil, nil, 0, errQUICShort
	}
	// 长包头：0x80 置位；0x40 是 fixed bit，也必须是 1。
	if pkt[0]&0xc0 != 0xc0 {
		return "", nil, nil, 0, errQUICNotInitial
	}
	if len(pkt) < 7 {
		return "", nil, nil, 0, errQUICShort
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	typ := (pkt[0] >> 4) & 0x03
	isV2 := ver == quicV2Version
	if ver == 0 {
		return "", nil, nil, len(pkt), errQUICBadVersion // Version Negotiation 占满 datagram
	}
	if ver != 1 && !isV2 {
		// 未知版本：包类型/length 布局不可信，无法跳过。
		return "", nil, nil, 0, errQUICBadVersion
	}
	if initial, retry := quicIsInitial(ver, typ); !initial {
		// fix54r37: 非 Initial 按 length 跳过，继续找后面的 Initial。
		return "", nil, nil, skipLongHeader(pkt, retry), errQUICNotInitial
	}
	dcidLen := int(pkt[5])
	// r50: dcidLen==0 is illegal for a client Initial (RFC 9000
	// requires >=8) but the keys still derive from the empty
	// DCID; a server that accepts it would have been unjudged.
	if dcidLen > 20 || len(pkt) < 6+dcidLen+1 {
		return "", nil, nil, 0, errQUICShort
	}
	dcid := pkt[6 : 6+dcidLen]
	p := 6 + dcidLen
	scidLen := int(pkt[p])
	p++
	if scidLen > 20 || len(pkt) < p+scidLen+1 {
		return "", nil, nil, 0, errQUICShort
	}
	p += scidLen
	tokenLen, n, err := readVarint(pkt[p:])
	if err != nil {
		return "", nil, nil, 0, err
	}
	p += n
	if uint64(len(pkt)) < uint64(p)+tokenLen {
		return "", nil, nil, 0, errQUICShort
	}
	p += int(tokenLen)
	length, n, err := readVarint(pkt[p:])
	if err != nil {
		return "", nil, nil, 0, err
	}
	p += n
	if p >= len(pkt) {
		return "", nil, nil, 0, errQUICShort
	}
	pnOffset := p
	if uint64(len(pkt)) < uint64(pnOffset)+4+16 {
		return "", nil, nil, 0, errQUICShort
	}

	// 派生客户端 Initial 密钥（RFC 9001 §5.2）。
	salt, label := quicV1Salt, "quic"
	if isV2 {
		salt, label = quicV2Salt, "quicv2"
	}
	// fix54r33 根因: RFC 9001 §5.2 两步派生，旧代码漏 "client in"
	// 中间步、直接从 initial_secret 派 key，真实 Initial 永远解不开
	// （测试 fixture 用了同样的错派生才一直绿）。
	initial := hmacSHA256(salt, dcid) // r47: stack arrays, no heap secrets
	clientSecret := hkdfExpandLabelArr(initial[:], "client in", 32)
	keyArr := hkdfExpandLabelArr(clientSecret[:], label+" key", 16)
	ivArr := hkdfExpandLabelArr(clientSecret[:], label+" iv", 12)
	hpArr := hkdfExpandLabelArr(clientSecret[:], label+" hp", 16)
	key, iv, hp := keyArr[:16], ivArr[:12], hpArr[:16]

	// 去头保护：mask 用 hp 对 pn_offset+4 起的 16 字节做 AES-ECB。
	block, err := aes.NewCipher(hp)
	if err != nil {
		return "", nil, nil, 0, err
	}
	sample := pkt[pnOffset+4 : pnOffset+4+16]
	var mask [16]byte // r47: stack, was a heap slice per Initial
	block.Encrypt(mask[:], sample)
	// fix54r3: pn 长度藏在受保护首字节（pkt[0]）的低 2 位，必须先用
	// mask[0] 解保护再读（RFC 9000 §17.2）；旧代码误读 pn 首字节
	// pkt[pnOffset]^mask[1]，真实包（pn 通常为 0）会算错 pnLen。
	pnLen := int((pkt[0]^mask[0])&0x03) + 1
	var hdrBuf [64]byte // r47: pnOffset is ~18 in practice
	var hdr []byte
	if pnOffset+pnLen <= len(hdrBuf) {
		hdr = hdrBuf[:pnOffset+pnLen]
	} else {
		hdr = make([]byte, pnOffset+pnLen)
	}
	copy(hdr, pkt[:pnOffset+pnLen])
	hdr[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		hdr[pnOffset+i] ^= mask[1+i]
	}
	keyBlock, err := aes.NewCipher(key) // r47: error, not mustAES panic
	if err != nil {
		return "", nil, nil, 0, err
	}
	aead, err := cipher.NewGCM(keyBlock)
	if err != nil {
		return "", nil, nil, 0, err
	}
	var nonceBuf [12]byte
	nonce := nonceBuf[:]
	copy(nonce, iv)
	for i := 0; i < pnLen; i++ {
		nonce[len(nonce)-pnLen+i] ^= hdr[pnOffset+i]
	}
	end := pnOffset + int(length)
	if end > len(pkt) || end < pnOffset+pnLen {
		return "", nil, nil, 0, errQUICShort
	}
	plain, err := aead.Open(nil, nonce, pkt[pnOffset+pnLen:end], hdr)
	if err != nil {
		// consumed 仍报出：coalesced 后面的 Initial 还能试。
		return "", nil, nil, pnOffset + int(length), errQUICDecryptFail
	}

	// fix54r33: CRYPTO 帧按 offset 重组（可多帧/乱序/分片），
	// ACK 帧正确跳过（旧代码遇 ACK 直接放弃），其余帧跳过未知长度
	// 无法定位则停。只拼连续前缀，ClientHello 完整才判。
	consumed := pnOffset + int(length)
	segs := make(map[uint64][]byte, 2)
	var maxEnd uint64
	for i := 0; i < len(plain); {
		ft := plain[i]
		i++
		switch ft {
		case 0x00, 0x01: // PADDING / PING
		case 0x02, 0x03: // ACK / ACK+ECN: largest,delay,range_count,first_range,[gap,len]*
			ok := true
			var ranges uint64
			for k := 0; k < 4; k++ {
				v, n, e := readVarint(plain[i:])
				if e != nil {
					ok = false
					break
				}
				i += n
				if k == 2 {
					ranges = v
				}
			}
			for r := uint64(0); ok && r < ranges; r++ {
				for k := 0; k < 2; k++ {
					_, n, e := readVarint(plain[i:])
					if e != nil {
						ok = false
						break
					}
					i += n
				}
			}
			if ok && ft == 0x03 {
				for k := 0; k < 3; k++ {
					_, n, e := readVarint(plain[i:])
					if e != nil {
						ok = false
						break
					}
					i += n
				}
			}
			if !ok {
				sni, extra, err := sniCandidatesFromClientHello(assembleCrypto(segs, maxEnd))
				return sni, extra, segs, consumed, err
			}
		case 0x06: // CRYPTO
			off, n1, e := readVarint(plain[i:])
			if e != nil {
				return "", nil, segs, consumed, e
			}
			i += n1
			ln, n2, e := readVarint(plain[i:])
			if e != nil {
				return "", nil, segs, consumed, e
			}
			i += n2
			if uint64(len(plain)) < uint64(i)+ln || off > 65536 || ln > 65536 {
				return "", nil, segs, consumed, errQUICShort
			}
			if _, dup := segs[off]; !dup { // r50: first copy wins (see mergeCryptoSegs)
				segs[off] = plain[i : i+int(ln)]
			}
			if off+ln > maxEnd {
				maxEnd = off + ln
			}
			i += int(ln)
		default:
			sni, extra, err := sniCandidatesFromClientHello(assembleCrypto(segs, maxEnd))
			return sni, extra, segs, consumed, err
		}
	}
	sni, extra, err := sniCandidatesFromClientHello(assembleCrypto(segs, maxEnd))
	return sni, extra, segs, consumed, err
}

// mergeCryptoSegs merges src CRYPTO segments into dst with
// first-received-wins on overlapping bytes (r50). Overlapping
// CRYPTO data must be identical per RFC 9000; when a crafted
// second copy disagrees (allowed SNI over blocked SNI), stacks
// that keep the first copy were judged on the second here —
// the old map overwrite, plus assembleCrypto's random map
// iteration order, made the judged hello nondeterministic.
// Only the uncovered sub-ranges of each src segment are added.
func mergeCryptoSegs(dst, src map[uint64][]byte) {
	for off, seg := range src {
		// Subtract dst coverage from [off, off+len(seg)).
		type span struct{ lo, hi uint64 }
		spans := []span{{off, off + uint64(len(seg))}}
		for doff, dseg := range dst {
			dlo, dhi := doff, doff+uint64(len(dseg))
			var next []span
			for _, sp := range spans {
				if dhi <= sp.lo || dlo >= sp.hi {
					next = append(next, sp)
					continue
				}
				if dlo > sp.lo {
					next = append(next, span{sp.lo, dlo})
				}
				if dhi < sp.hi {
					next = append(next, span{dhi, sp.hi})
				}
			}
			spans = next
			if len(spans) == 0 {
				break
			}
		}
		for _, sp := range spans {
			cp := make([]byte, sp.hi-sp.lo)
			copy(cp, seg[sp.lo-off:sp.hi-off])
			dst[sp.lo] = cp
		}
	}
}

// assembleCrypto 拼 offset 连续前缀（r50: 重叠段先到优先，见
// mergeCryptoSegs；段按 offset 排序后填充，结果确定性）。
func assembleCrypto(segs map[uint64][]byte, maxEnd uint64) []byte {
	if len(segs) == 0 || maxEnd > 65536 {
		return nil
	}
	// r47: the common case is one CRYPTO segment at offset 0 —
	// return it as-is instead of copying into a fresh buffer plus
	// a filled[] bitmap. Callers only read the result
	// (sniFromClientHello / clientHelloComplete).
	if len(segs) == 1 {
		if seg, ok := segs[0]; ok {
			return seg
		}
	}
	offs := make([]uint64, 0, len(segs))
	for off := range segs {
		offs = append(offs, off)
	}
	sort.Slice(offs, func(i, j int) bool { return offs[i] < offs[j] })
	buf := make([]byte, maxEnd)
	filled := make([]bool, maxEnd)
	for _, off := range offs {
		seg := segs[off]
		for j := range seg {
			if off+uint64(j) < maxEnd && !filled[off+uint64(j)] {
				buf[off+uint64(j)] = seg[j]
				filled[off+uint64(j)] = true
			}
		}
	}
	n := uint64(0)
	for n < maxEnd && filled[n] {
		n++
	}
	return buf[:n]
}

// sniFromClientHello 从 TLS ClientHello 里取 server_name（extension 0）。
func sniFromClientHello(b []byte) (string, error) {
	name, _, err := sniCandidatesFromClientHello(b)
	return name, err
}

// sniCandidatesFromClientHello is sniFromClientHello plus additional
// distinct server_name candidates (r49, see parseTLSServerNamesState).
// It also aligns two QUIC-only discards with the TCP parser: a
// malformed extension tail no longer throws away a name already
// read (r48 fixed TCP only), and an extension block overclaiming
// its length in a COMPLETE hello is clamped instead of returning
// errQUICNoSNI. An incomplete hello (CRYPTO fragment still pending)
// keeps returning errQUICNoSNI so no allow verdict is pinned before a
// later fragment can reveal an ECH extension.
func sniCandidatesFromClientHello(b []byte) (string, []string, error) {
	if len(b) < 4 || b[0] != 0x01 { // handshake type = client_hello
		return "", nil, errQUICNoSNI
	}
	complete := clientHelloComplete(b)
	// 跳过 handshake 头（1 类型 + 3 长度）
	p := 4
	skip := func(n int) bool { p += n; return p <= len(b) }
	if !skip(2 + 32) { // legacy_version + random
		return "", nil, errQUICNoSNI
	}
	if p >= len(b) {
		return "", nil, errQUICNoSNI
	}
	sidLen := int(b[p])
	if !skip(1 + sidLen) {
		return "", nil, errQUICNoSNI
	}
	if p+2 > len(b) {
		return "", nil, errQUICNoSNI
	}
	csLen := int(binary.BigEndian.Uint16(b[p:]))
	if !skip(2 + csLen) {
		return "", nil, errQUICNoSNI
	}
	if p >= len(b) {
		return "", nil, errQUICNoSNI
	}
	compLen := int(b[p])
	if !skip(1 + compLen) {
		return "", nil, errQUICNoSNI
	}
	if p+2 > len(b) {
		return "", nil, errQUICNoSNI
	}
	extTotal := int(binary.BigEndian.Uint16(b[p:]))
	p += 2
	endExt := p + extTotal
	if endExt > len(b) {
		if !complete {
			return "", nil, errQUICNoSNI // fragment pending: wait
		}
		endExt = len(b) // complete hello, overclaimed ext block: clamp
	}
	name := ""
	var extra []string
	ech := false
	for p+4 <= endExt {
		et := binary.BigEndian.Uint16(b[p:])
		el := int(binary.BigEndian.Uint16(b[p+2:]))
		p += 4
		if p+el > endExt {
			break // r49: malformed tail must not discard a name already read
		}
		switch et {
		case echExtensionType: // r48: keep outer name for block-only judging
			ech = true
		case 0: // server_name (list_len(2)+type(1)+name_len(2)+name, RFC 6066)
			n, ex := parseServerNameListAll(b[p : p+el])
			name, extra = addCandidate(name, extra, n)
			for _, e := range ex {
				name, extra = addCandidate(name, extra, e)
			}
		}
		p += el
	}
	if ech {
		return name, extra, errQUICECH // r48: outer name for block-only judging
	}
	if name != "" {
		return name, extra, nil
	}
	return "", nil, errQUICNoSNI
}

// echExtensionType is the TLS encrypted_client_hello extension (RFC 9849).
const echExtensionType = 0xfe0d

func addCandidate(first string, extra []string, n string) (string, []string) {
	if n == "" || n == first {
		return first, extra
	}
	if first == "" {
		return n, extra
	}
	for _, e := range extra {
		if e == n {
			return first, extra
		}
	}
	if len(extra) >= 7 {
		return first, extra
	}
	return first, append(extra, n)
}

func parseServerNameList(b []byte) (string, bool) {
	name, _ := parseServerNameListAll(b)
	return name, name != ""
}

// parseServerNameListAll returns every valid host_name entry in a
// server_name extension (r49: the old parser returned the first and,
// worse, an invalid first entry hid a valid later one).
func parseServerNameListAll(b []byte) (string, []string) {
	// list length(2), then entries: type(1) name length(2) name
	if len(b) < 2 {
		return "", nil
	}
	listLen := int(binary.BigEndian.Uint16(b[0:2]))
	b = b[2:]
	if listLen < len(b) {
		b = b[:listLen]
	}
	first := ""
	var extra []string
	for len(b) >= 3 {
		ntype := b[0]
		nlen := int(binary.BigEndian.Uint16(b[1:3]))
		b = b[3:]
		if nlen > len(b) {
			break
		}
		if ntype == 0 {
			// r50: byte-clean in a stack buffer (the old
			// ToLower(string(...)) allocated twice per name),
			// and normalise the differentials some stacks
			// route by: root trailing dots (r46), a leading
			// "*." and a ":port" suffix — all three used to
			// make the candidate unusable and unjudged.
			if name, ok := cleanSNIName(b[:nlen]); ok {
				first, extra = addCandidate(first, extra, name)
				if len(extra) >= 7 {
					break
				}
			}
		}
		b = b[nlen:]
	}
	return first, extra
}

// cleanSNIName normalises one server_name entry: lowercases,
// strips a leading "*.", a ":digits" port suffix and root trailing
// dots, validates. One allocation (the returned string).
func cleanSNIName(v []byte) (string, bool) {
	if len(v) >= 2 && v[0] == '*' && v[1] == '.' {
		v = v[2:]
	}
	// ":port" suffix (digits only, not inside a bracketed literal).
	if i := bytes.LastIndexByte(v, ':'); i > 0 && bytes.IndexByte(v, ']') < 0 {
		digits := i+1 < len(v)
		for _, c := range v[i+1:] {
			if c < '0' || c > '9' {
				digits = false
				break
			}
		}
		if digits {
			v = v[:i]
		}
	}
	for len(v) > 0 && v[len(v)-1] == '.' {
		v = v[:len(v)-1]
	}
	if len(v) == 0 || len(v) > 253 {
		return "", false
	}
	var buf [253]byte
	prevDot := true // leading dot is an empty label
	for i, c := range v {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return "", false
		}
		if c == '.' && prevDot {
			return "", false // empty label
		}
		prevDot = c == '.'
		buf[i] = c
	}
	if prevDot {
		return "", false
	}
	return string(buf[:len(v)]), true
}
