package keys

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

const masterKeySize = 32

var (
	errInvalidMasterKey = errors.New("master key must be hex or base64 that decodes to 32 bytes")
	errWeakMasterKey    = errors.New("master key is too weak")
)

// ParseMasterKey decodes a hex or base64 master key and requires exactly 32
// bytes. The returned slice must be zeroed by the caller when it is no longer
// needed. The encoded value is never included in the error.
func ParseMasterKey(encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, errInvalidMasterKey
	}
	if decoded, err := hex.DecodeString(encoded); err == nil {
		return checkedMasterKey(decoded)
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		decoded, err := enc.DecodeString(encoded)
		if err != nil {
			continue
		}
		return checkedMasterKey(decoded)
	}
	return nil, errInvalidMasterKey
}

func checkedMasterKey(decoded []byte) ([]byte, error) {
	if len(decoded) != masterKeySize {
		Zero(decoded)
		return nil, errInvalidMasterKey
	}
	if weakMasterKey(decoded) {
		Zero(decoded)
		return nil, errWeakMasterKey
	}
	out := make([]byte, masterKeySize)
	copy(out, decoded)
	Zero(decoded)
	return out, nil
}

func weakMasterKey(key []byte) bool {
	var acc byte
	for _, b := range key {
		acc |= b
	}
	if acc == 0 {
		return true
	}
	same := true
	for _, b := range key[1:] {
		if subtle.ConstantTimeByteEq(b, key[0]) != 1 {
			same = false
			break
		}
	}
	return same
}

// MasterKeyID returns the short identifier stored with values encrypted under
// key. It is derived from the master key and does not reveal the key.
func MasterKeyID(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:8])
}

// Zero overwrites buf. It is used for master keys and plaintext private keys.
func Zero(buf []byte) {
	for i := range buf {
		buf[i] = 0
	}
}
