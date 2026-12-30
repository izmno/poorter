package keys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const nonceSize = 12

var errDecrypt = errors.New("cannot decrypt signing key")

func associatedData(masterKeyID, kid string) []byte {
	return []byte(masterKeyID + "\x00" + kid)
}

func encryptPrivateKey(masterKey []byte, kid string, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return "", fmt.Errorf("cannot encrypt signing key")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("cannot encrypt signing key")
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("cannot encrypt signing key")
	}
	id := MasterKeyID(masterKey)
	sealed := gcm.Seal(nil, nonce, plaintext, associatedData(id, kid))
	payload := make([]byte, 0, len(nonce)+len(sealed))
	payload = append(payload, nonce...)
	payload = append(payload, sealed...)
	return id + "." + base64.StdEncoding.EncodeToString(payload), nil
}

func decryptPrivateKey(masterKey []byte, kid, stored string) ([]byte, error) {
	id := MasterKeyID(masterKey)
	if !strings.HasPrefix(stored, id) {
		return nil, errDecrypt
	}
	rest := strings.TrimPrefix(stored, id)
	if !strings.HasPrefix(rest, ".") {
		return nil, errDecrypt
	}
	payload, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(rest, "."))
	if err != nil || len(payload) < nonceSize+gcmOverhead {
		return nil, errDecrypt
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, errDecrypt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errDecrypt
	}
	plain, err := gcm.Open(nil, payload[:nonceSize], payload[nonceSize:], associatedData(id, kid))
	if err != nil {
		return nil, errDecrypt
	}
	return plain, nil
}

const gcmOverhead = 16

func storedNonce(stored string) ([]byte, error) {
	dot := strings.IndexByte(stored, '.')
	if dot < 0 {
		return nil, errDecrypt
	}
	payload, err := base64.StdEncoding.DecodeString(stored[dot+1:])
	if err != nil || len(payload) < nonceSize {
		return nil, errDecrypt
	}
	nonce := make([]byte, nonceSize)
	copy(nonce, payload[:nonceSize])
	return nonce, nil
}
