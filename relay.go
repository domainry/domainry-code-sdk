package praxissdk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

var relayKeyContext = []byte("praxis-relay-http-v1\x00")

func relayKey(token string) []byte {
	material := make([]byte, 0, len(relayKeyContext)+len(token))
	material = append(material, relayKeyContext...)
	material = append(material, token...)
	digest := sha256.Sum256(material)
	return digest[:]
}

func sealRelayFrame(key []byte, direction string, sequence uint64, plaintext []byte) ([]byte, error) {
	gcm, err := relayGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := make([]byte, 8+len(nonce), 8+len(nonce)+len(plaintext)+gcm.Overhead())
	binary.BigEndian.PutUint64(sealed[:8], sequence)
	copy(sealed[8:], nonce)
	sealed = gcm.Seal(sealed, nonce, plaintext, relayAdditionalData(direction, sequence))
	return sealed, nil
}

func openRelayFrame(key []byte, direction string, sequence uint64, sealed []byte) ([]byte, error) {
	gcm, err := relayGCM(key)
	if err != nil {
		return nil, err
	}
	minimum := 8 + gcm.NonceSize() + gcm.Overhead()
	if len(sealed) < minimum {
		return nil, errors.New("Relay frame is truncated")
	}
	if binary.BigEndian.Uint64(sealed[:8]) != sequence {
		return nil, errors.New("Relay frame sequence is invalid")
	}
	nonce := sealed[8 : 8+gcm.NonceSize()]
	plaintext, err := gcm.Open(nil, nonce, sealed[8+gcm.NonceSize():], relayAdditionalData(direction, sequence))
	if err != nil {
		return nil, errors.New("Relay frame authentication failed")
	}
	return plaintext, nil
}

func relayGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func relayAdditionalData(direction string, sequence uint64) []byte {
	return []byte(fmt.Sprintf("praxis-relay-http-v1:%s:%d", direction, sequence))
}
