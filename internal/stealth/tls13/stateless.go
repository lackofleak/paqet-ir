package tls13

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"

	"paqet/internal/stealth/record"
)

const (
	// StatelessTLSHeaderLen is the 5-byte TLS 1.3 Application Data record header:
	// 0x17 0x03 0x03 <uint16_be(bodyLen)>.
	StatelessTLSHeaderLen = 5
	// StatelessPubKeyLen is the 32-byte ephemeral X25519 public key length.
	StatelessPubKeyLen = 32
	// StatelessSaltLen aliases StatelessPubKeyLen for compatibility.
	StatelessSaltLen = StatelessPubKeyLen
	// StatelessMetaLen is the 16-byte masked metadata block: [ts_unix_be64(8B)][pad_len_be16(2B)][rand(6B)].
	StatelessMetaLen = 16
	// StatelessTagLen is the 16-byte HMAC-SHA256 authentication tag.
	StatelessTagLen = 16
	// StatelessHeaderLen is the minimum wire length of a 0-RTT stateless_psk initiation record (69B).
	StatelessHeaderLen = StatelessTLSHeaderLen + StatelessPubKeyLen + StatelessMetaLen + StatelessTagLen
	// StatelessConfirmHeaderLen is the minimum wire length of a stateless_psk server-confirm record (53B).
	StatelessConfirmHeaderLen = StatelessTLSHeaderLen + StatelessPubKeyLen + StatelessTagLen
	// StatelessMinPadLen and StatelessMaxPadLen bound the random padding appended to init/confirm records.
	StatelessMinPadLen = 16
	StatelessMaxPadLen = 128

	statelessRecordTypeAppData byte = 0x17
	statelessTLSVersionMajor   byte = 0x03
	statelessTLSVersionMinor   byte = 0x03

	statelessMaskDomain        = "paqet-ir-v1-stateless-mask"
	statelessAuthDomain        = "paqet-ir-v1-stateless-auth"
	statelessConfirmDomain     = "paqet-ir-v1-stateless-confirm"
	statelessConfirmMetaDomain = "paqet-ir-v1-stateless-confirm-meta"
	statelessReplayDomain      = "paqet-ir-v1-stateless-replay"
	statelessInfoC2S           = "paqet-ir-v1-stateless-c2s"
	statelessInfoS2C           = "paqet-ir-v1-stateless-s2c"

	// Masked cipher negotiation metadata markers (XOR'd with HMAC-derived masks on the wire).
	statelessMetaMagic0 byte = 0x50 // 'P'
	statelessMetaMagic1 byte = 0x31 // '1'

	StatelessCipherPrefChaCha20  byte = 0x00
	StatelessCipherPrefAES128GCM byte = 0x01
	StatelessCipherPrefAutoAES   byte = 0x02
	StatelessCipherPrefAutoNoAES byte = 0x03
)

func encodeClientCipherPref(cipherPref string) byte {
	switch strings.ToLower(strings.TrimSpace(cipherPref)) {
	case record.CipherChaCha20Poly1305:
		return StatelessCipherPrefChaCha20
	case record.CipherAES128GCM:
		return StatelessCipherPrefAES128GCM
	default:
		if record.HasHardwareAES() {
			return StatelessCipherPrefAutoAES
		}
		return StatelessCipherPrefAutoNoAES
	}
}

// NegotiateStatelessCipher deterministically selects the session AEAD cipher for stateless_psk
// given the server's configured cipher preference and the client's authenticated preference code.
func NegotiateStatelessCipher(serverCipherPref string, clientPref byte, hasClientMeta bool) string {
	return negotiateStatelessCipherWithHW(serverCipherPref, clientPref, hasClientMeta, record.HasHardwareAES())
}

func negotiateStatelessCipherWithHW(serverCipherPref string, clientPref byte, hasClientMeta bool, serverHasAES bool) string {
	if !hasClientMeta {
		// Backward compatibility with v1.2 stateless_psk clients that always use ChaCha20-Poly1305.
		return record.CipherChaCha20Poly1305
	}
	switch strings.ToLower(strings.TrimSpace(serverCipherPref)) {
	case record.CipherAES128GCM:
		return record.CipherAES128GCM
	case record.CipherChaCha20Poly1305:
		return record.CipherChaCha20Poly1305
	default:
		// Server is "auto": honor explicit client choice; if both are "auto", pick AES-128-GCM
		// only when both peers have hardware AES acceleration so heterogeneous CPUs never pay
		// software-AES penalties or fail to decrypt.
		switch clientPref {
		case StatelessCipherPrefAES128GCM:
			return record.CipherAES128GCM
		case StatelessCipherPrefChaCha20:
			return record.CipherChaCha20Poly1305
		case StatelessCipherPrefAutoAES:
			if serverHasAES {
				return record.CipherAES128GCM
			}
			return record.CipherChaCha20Poly1305
		default:
			return record.CipherChaCha20Poly1305
		}
	}
}

// EncodeStatelessInit builds a TLS 1.3 AppData-wrapped 0-RTT initiation record
// carrying an ephemeral X25519 client public key (C_pub) for stealth.mode="stateless_psk":
//
//	hdr        (5B)       = 0x17 0x03 0x03 uint16_be(32 + 16 + 16 + pad_len)
//	C_pub      (32B)      = ephemeral X25519 public key
//	plain_meta (16B)      = ts_unix_be64 (8B) || pad_len_be16 (2B) || rand (6B)
//	mask       (16B)      = HMAC-SHA256(psk, "paqet-ir-v1-stateless-mask" || C_pub)[0:16]
//	padding    (pad_len)  = crypto/rand
//	tag        (16B)      = HMAC-SHA256(psk, "paqet-ir-v1-stateless-auth" || hdr || C_pub || plain_meta || padding)[0:16]
//	wire                  = hdr || C_pub || (plain_meta XOR mask) || tag || padding
func EncodeStatelessInit(psk []byte, now time.Time) ([]byte, *ecdh.PrivateKey, error) {
	return EncodeStatelessInitWithCipher(psk, now, "")
}

// EncodeStatelessInitWithCipher builds a TLS 1.3 AppData-wrapped 0-RTT initiation record
// embedding the client's masked cipher preference ("auto", "aes128gcm", or "chacha20poly1305").
func EncodeStatelessInitWithCipher(psk []byte, now time.Time, cipherPref string) ([]byte, *ecdh.PrivateKey, error) {
	if len(psk) != PSKLen {
		return nil, nil, ErrInvalidPSK
	}

	cPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("tls13: generate stateless x25519 key: %w", err)
	}
	cPub := cPriv.PublicKey().Bytes()

	padLen := randomPadLen(StatelessMinPadLen, StatelessMaxPadLen)
	payload, err := encodeStatelessInitWithPub(psk, cPub, padLen, now, encodeClientCipherPref(cipherPref))
	if err != nil {
		return nil, nil, err
	}
	return payload, cPriv, nil
}

func encodeStatelessInitWithPub(psk, cPub []byte, padLen int, now time.Time, cipherCode byte) ([]byte, error) {
	if len(cPub) != StatelessPubKeyLen {
		return nil, fmt.Errorf("tls13: invalid stateless client public key len %d", len(cPub))
	}
	if padLen < 0 || padLen > StatelessMaxPadLen {
		return nil, fmt.Errorf("tls13: invalid stateless padLen %d", padLen)
	}

	var plainMeta [StatelessMetaLen]byte
	binary.BigEndian.PutUint64(plainMeta[0:8], uint64(now.Unix()))
	binary.BigEndian.PutUint16(plainMeta[8:10], uint16(padLen))
	plainMeta[10] = statelessMetaMagic0
	plainMeta[11] = statelessMetaMagic1
	plainMeta[12] = cipherCode
	plainMeta[13] = ^cipherCode
	if _, err := rand.Read(plainMeta[14:16]); err != nil {
		return nil, fmt.Errorf("tls13: generate stateless meta entropy: %w", err)
	}

	padding := make([]byte, padLen)
	if padLen > 0 {
		if _, err := rand.Read(padding); err != nil {
			return nil, fmt.Errorf("tls13: generate stateless padding: %w", err)
		}
	}

	bodyLen := StatelessPubKeyLen + StatelessMetaLen + StatelessTagLen + padLen
	out := make([]byte, StatelessTLSHeaderLen+bodyLen)
	out[0] = statelessRecordTypeAppData
	out[1] = statelessTLSVersionMajor
	out[2] = statelessTLSVersionMinor
	binary.BigEndian.PutUint16(out[3:5], uint16(bodyLen))

	hdr := out[0:StatelessTLSHeaderLen]
	mask := computeStatelessMask(psk, cPub)
	tag := computeStatelessAuthTag(psk, hdr, cPub, plainMeta[:], padding)

	pubOff := StatelessTLSHeaderLen
	metaOff := pubOff + StatelessPubKeyLen
	tagOff := metaOff + StatelessMetaLen
	padOff := tagOff + StatelessTagLen

	copy(out[pubOff:metaOff], cPub)
	for i := 0; i < StatelessMetaLen; i++ {
		out[metaOff+i] = plainMeta[i] ^ mask[i]
	}
	copy(out[tagOff:padOff], tag[:])
	copy(out[padOff:], padding)
	return out, nil
}

// VerifyStatelessInit authenticates an incoming TLS 1.3 AppData-wrapped 0-RTT stateless_psk
// initiation record in constant time BEFORE touching the replay cache (preventing replay-state
// pollution by scanners). On success it returns the validated ephemeral X25519 client public
// key (C_pub), the exact number of init bytes consumed (allowing GRO-coalesced trailing records
// to be processed), and ok=true. On any failure it returns ok=false so the server silently
// drops the packet with zero reply bytes.
func VerifyStatelessInit(psk, payload []byte, now time.Time, window time.Duration, cache *ReplayCache) (*ecdh.PublicKey, int, bool) {
	pub, _, _, consumed, ok := VerifyStatelessInitWithCipher(psk, payload, now, window, cache)
	return pub, consumed, ok
}

// VerifyStatelessInitWithCipher authenticates an incoming 0-RTT stateless_psk initiation record
// and also extracts the client's masked cipher preference when present.
func VerifyStatelessInitWithCipher(psk, payload []byte, now time.Time, window time.Duration, cache *ReplayCache) (*ecdh.PublicKey, byte, bool, int, bool) {
	if len(psk) != PSKLen || len(payload) < StatelessHeaderLen {
		return nil, 0, false, 0, false
	}
	if window <= 0 {
		window = DefaultReplayWindow
	}

	if payload[0] != statelessRecordTypeAppData ||
		payload[1] != statelessTLSVersionMajor ||
		payload[2] != statelessTLSVersionMinor {
		return nil, 0, false, 0, false
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	minBodyLen := StatelessPubKeyLen + StatelessMetaLen + StatelessTagLen
	if recLen < minBodyLen || recLen > minBodyLen+StatelessMaxPadLen {
		return nil, 0, false, 0, false
	}
	totalLen := StatelessTLSHeaderLen + recLen
	if len(payload) < totalLen {
		return nil, 0, false, 0, false
	}

	hdr := payload[0:StatelessTLSHeaderLen]
	pubOff := StatelessTLSHeaderLen
	metaOff := pubOff + StatelessPubKeyLen
	tagOff := metaOff + StatelessMetaLen
	padOff := tagOff + StatelessTagLen

	cPubBytes := payload[pubOff:metaOff]
	if isAllZero(cPubBytes) {
		return nil, 0, false, 0, false
	}

	mask := computeStatelessMask(psk, cPubBytes)
	var plainMeta [StatelessMetaLen]byte
	for i := 0; i < StatelessMetaLen; i++ {
		plainMeta[i] = payload[metaOff+i] ^ mask[i]
	}

	padLen := int(binary.BigEndian.Uint16(plainMeta[8:10]))
	if padLen > StatelessMaxPadLen || StatelessHeaderLen+padLen != totalLen {
		return nil, 0, false, 0, false
	}

	gotTag := payload[tagOff:padOff]
	padding := payload[padOff:totalLen]
	wantTag := computeStatelessAuthTag(psk, hdr, cPubBytes, plainMeta[:], padding)

	// CRITICAL: Constant-time MAC verification BEFORE touching the replay cache.
	if subtle.ConstantTimeCompare(gotTag, wantTag[:]) != 1 {
		return nil, 0, false, 0, false
	}

	tsSec := int64(binary.BigEndian.Uint64(plainMeta[0:8]))
	diff := now.Unix() - tsSec
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(window.Seconds()) {
		return nil, 0, false, 0, false
	}

	clientPub, err := ecdh.X25519().NewPublicKey(cPubBytes)
	if err != nil {
		return nil, 0, false, 0, false
	}

	if cache != nil {
		rkey := statelessReplayKey(cPubBytes)
		if !cache.AddIfNew(rkey, now, 2*window) {
			return nil, 0, false, 0, false
		}
	}

	var cipherPref byte
	hasMeta := false
	if plainMeta[10] == statelessMetaMagic0 &&
		plainMeta[11] == statelessMetaMagic1 &&
		plainMeta[13] == ^plainMeta[12] &&
		plainMeta[12] <= StatelessCipherPrefAutoNoAES {
		cipherPref = plainMeta[12]
		hasMeta = true
	}

	return clientPub, cipherPref, hasMeta, totalLen, true
}

// EncodeStatelessConfirm generates an ephemeral X25519 server keypair, computes the PFS
// shared secret against clientPub, derives directional ChaCha20-Poly1305 SessionKeys via
// HKDF-SHA256(PSK || X25519_shared, C_pub || S_pub, dir), and returns the HMAC-authenticated
// server-confirm record wrapped in a 5-byte TLS 1.3 AppData header:
//
//	hdr     (5B)      = 0x17 0x03 0x03 uint16_be(32 + 16 + pad_len)
//	S_pub   (32B)     = ephemeral X25519 server public key
//	padding (pad_len) = crypto/rand
//	tag     (16B)     = HMAC-SHA256(psk, "paqet-ir-v1-stateless-confirm" || hdr || C_pub || S_pub || padding)[0:16]
//	wire              = hdr || S_pub || tag || padding
func EncodeStatelessConfirm(psk []byte, clientPub *ecdh.PublicKey) ([]byte, SessionKeys, error) {
	return EncodeStatelessConfirmWithCipher(psk, clientPub, record.CipherChaCha20Poly1305)
}

// EncodeStatelessConfirmWithCipher generates an ephemeral X25519 server keypair, derives
// PFS SessionKeys, and embeds the HMAC-masked chosen AEAD cipher inside the authenticated
// confirm record so client and server always select the identical cipher.
func EncodeStatelessConfirmWithCipher(psk []byte, clientPub *ecdh.PublicKey, chosenCipher string) ([]byte, SessionKeys, error) {
	if len(psk) != PSKLen {
		return nil, SessionKeys{}, ErrInvalidPSK
	}
	if clientPub == nil {
		return nil, SessionKeys{}, fmt.Errorf("tls13: nil stateless client public key")
	}
	normCipher, err := record.NormalizeCipher(chosenCipher)
	if err != nil {
		return nil, SessionKeys{}, err
	}

	sPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, SessionKeys{}, fmt.Errorf("tls13: generate stateless server x25519 key: %w", err)
	}
	shared, err := sPriv.ECDH(clientPub)
	if err != nil {
		return nil, SessionKeys{}, fmt.Errorf("tls13: stateless server x25519 ecdh: %w", err)
	}
	defer clear(shared)

	cPubBytes := clientPub.Bytes()
	sPubBytes := sPriv.PublicKey().Bytes()

	keys, err := DeriveStatelessSessionKeys(psk, shared, cPubBytes, sPubBytes)
	if err != nil {
		return nil, SessionKeys{}, err
	}
	keys.Cipher = normCipher

	padLen := randomPadLen(StatelessMinPadLen, StatelessMaxPadLen)
	padding := make([]byte, padLen)
	if padLen > 0 {
		if _, err := rand.Read(padding); err != nil {
			return nil, SessionKeys{}, fmt.Errorf("tls13: generate stateless confirm padding: %w", err)
		}
	}
	if len(padding) >= 4 {
		var code byte = StatelessCipherPrefChaCha20
		if normCipher == record.CipherAES128GCM {
			code = StatelessCipherPrefAES128GCM
		}
		metaMask := computeStatelessConfirmMetaMask(psk, cPubBytes, sPubBytes)
		padding[0] = statelessMetaMagic0 ^ metaMask[0]
		padding[1] = statelessMetaMagic1 ^ metaMask[1]
		padding[2] = code ^ metaMask[2]
		padding[3] = (^code) ^ metaMask[3]
	}

	bodyLen := StatelessPubKeyLen + StatelessTagLen + padLen
	out := make([]byte, StatelessTLSHeaderLen+bodyLen)
	out[0] = statelessRecordTypeAppData
	out[1] = statelessTLSVersionMajor
	out[2] = statelessTLSVersionMinor
	binary.BigEndian.PutUint16(out[3:5], uint16(bodyLen))

	hdr := out[0:StatelessTLSHeaderLen]
	tag := computeStatelessConfirmTag(psk, hdr, cPubBytes, sPubBytes, padding)

	pubOff := StatelessTLSHeaderLen
	tagOff := pubOff + StatelessPubKeyLen
	padOff := tagOff + StatelessTagLen

	copy(out[pubOff:tagOff], sPubBytes)
	copy(out[tagOff:padOff], tag[:])
	copy(out[padOff:], padding)
	return out, keys, nil
}

// VerifyStatelessConfirm authenticates the server's TLS 1.3 AppData-wrapped S_pub confirm
// record in constant time against PSK and the client's C_pub, computes the X25519 PFS shared
// secret, and derives identical directional ChaCha20-Poly1305 SessionKeys.
func VerifyStatelessConfirm(psk []byte, clientPriv *ecdh.PrivateKey, payload []byte) (SessionKeys, int, bool) {
	if len(psk) != PSKLen || clientPriv == nil || len(payload) < StatelessConfirmHeaderLen {
		return SessionKeys{}, 0, false
	}

	if payload[0] != statelessRecordTypeAppData ||
		payload[1] != statelessTLSVersionMajor ||
		payload[2] != statelessTLSVersionMinor {
		return SessionKeys{}, 0, false
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	minBodyLen := StatelessPubKeyLen + StatelessTagLen
	if recLen < minBodyLen || recLen > minBodyLen+StatelessMaxPadLen {
		return SessionKeys{}, 0, false
	}
	totalLen := StatelessTLSHeaderLen + recLen
	if len(payload) < totalLen {
		return SessionKeys{}, 0, false
	}

	hdr := payload[0:StatelessTLSHeaderLen]
	pubOff := StatelessTLSHeaderLen
	tagOff := pubOff + StatelessPubKeyLen
	padOff := tagOff + StatelessTagLen

	sPubBytes := payload[pubOff:tagOff]
	if isAllZero(sPubBytes) {
		return SessionKeys{}, 0, false
	}
	gotTag := payload[tagOff:padOff]
	padding := payload[padOff:totalLen]
	cPubBytes := clientPriv.PublicKey().Bytes()
	wantTag := computeStatelessConfirmTag(psk, hdr, cPubBytes, sPubBytes, padding)

	if subtle.ConstantTimeCompare(gotTag, wantTag[:]) != 1 {
		return SessionKeys{}, 0, false
	}

	serverPub, err := ecdh.X25519().NewPublicKey(sPubBytes)
	if err != nil {
		return SessionKeys{}, 0, false
	}
	shared, err := clientPriv.ECDH(serverPub)
	if err != nil {
		return SessionKeys{}, 0, false
	}
	defer clear(shared)

	keys, err := DeriveStatelessSessionKeys(psk, shared, cPubBytes, sPubBytes)
	if err != nil {
		return SessionKeys{}, 0, false
	}
	keys.Cipher = record.CipherChaCha20Poly1305
	if len(padding) >= 4 {
		metaMask := computeStatelessConfirmMetaMask(psk, cPubBytes, sPubBytes)
		m0 := padding[0] ^ metaMask[0]
		m1 := padding[1] ^ metaMask[1]
		m2 := padding[2] ^ metaMask[2]
		m3 := padding[3] ^ metaMask[3]
		if m0 == statelessMetaMagic0 && m1 == statelessMetaMagic1 && m3 == ^m2 {
			switch m2 {
			case StatelessCipherPrefAES128GCM:
				keys.Cipher = record.CipherAES128GCM
			case StatelessCipherPrefChaCha20:
				keys.Cipher = record.CipherChaCha20Poly1305
			}
		}
	}
	return keys, totalLen, true
}

// DeriveStatelessSessionKeys derives directional 32-byte ChaCha20-Poly1305 TX/RX keys
// via HKDF-SHA256(PSK || X25519_shared, C_pub || S_pub, dir).
func DeriveStatelessSessionKeys(psk, sharedSecret, clientPub, serverPub []byte) (SessionKeys, error) {
	if len(psk) != PSKLen {
		return SessionKeys{}, ErrInvalidPSK
	}
	if len(sharedSecret) != StatelessPubKeyLen || isAllZero(sharedSecret) {
		return SessionKeys{}, fmt.Errorf("tls13: invalid stateless x25519 shared secret length %d", len(sharedSecret))
	}
	if len(clientPub) != StatelessPubKeyLen || isAllZero(clientPub) {
		return SessionKeys{}, fmt.Errorf("tls13: invalid stateless client public key length %d", len(clientPub))
	}
	if len(serverPub) != StatelessPubKeyLen || isAllZero(serverPub) {
		return SessionKeys{}, fmt.Errorf("tls13: invalid stateless server public key length %d", len(serverPub))
	}

	ikm := make([]byte, PSKLen+StatelessPubKeyLen)
	copy(ikm[0:PSKLen], psk)
	copy(ikm[PSKLen:], sharedSecret)
	defer clear(ikm)

	salt := make([]byte, 2*StatelessPubKeyLen)
	copy(salt[0:StatelessPubKeyLen], clientPub)
	copy(salt[StatelessPubKeyLen:], serverPub)

	var keys SessionKeys
	rC2S := hkdf.New(sha256.New, ikm, salt, []byte(statelessInfoC2S))
	if _, err := io.ReadFull(rC2S, keys.ClientToServer[:]); err != nil {
		return SessionKeys{}, fmt.Errorf("tls13: derive stateless c2s key: %w", err)
	}
	rS2C := hkdf.New(sha256.New, ikm, salt, []byte(statelessInfoS2C))
	if _, err := io.ReadFull(rS2C, keys.ServerToClient[:]); err != nil {
		return SessionKeys{}, fmt.Errorf("tls13: derive stateless s2c key: %w", err)
	}
	return keys, nil
}

func computeStatelessMask(psk, cPub []byte) [StatelessMetaLen]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(statelessMaskDomain))
	mac.Write(cPub)
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	var out [StatelessMetaLen]byte
	copy(out[:], sum[:StatelessMetaLen])
	return out
}

func computeStatelessAuthTag(psk, hdr, cPub, plainMeta, padding []byte) [StatelessTagLen]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(statelessAuthDomain))
	mac.Write(hdr)
	mac.Write(cPub)
	mac.Write(plainMeta)
	mac.Write(padding)
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	var out [StatelessTagLen]byte
	copy(out[:], sum[:StatelessTagLen])
	return out
}

func computeStatelessConfirmTag(psk, hdr, cPub, sPub, padding []byte) [StatelessTagLen]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(statelessConfirmDomain))
	mac.Write(hdr)
	mac.Write(cPub)
	mac.Write(sPub)
	mac.Write(padding)
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	var out [StatelessTagLen]byte
	copy(out[:], sum[:StatelessTagLen])
	return out
}

func computeStatelessConfirmMetaMask(psk, cPub, sPub []byte) [4]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(statelessConfirmMetaDomain))
	mac.Write(cPub)
	mac.Write(sPub)
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	var out [4]byte
	copy(out[:], sum[:4])
	return out
}

func statelessReplayKey(cPub []byte) [SaltLen]byte {
	h := sha256.New()
	h.Write([]byte(statelessReplayDomain))
	h.Write(cPub)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	var key [SaltLen]byte
	copy(key[:], sum[:SaltLen])
	return key
}

func randomPadLen(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	span := uint16(maxVal - minVal + 1)
	return minVal + int(binary.BigEndian.Uint16(b[:])%span)
}
