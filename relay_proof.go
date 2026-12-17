package praxissdk

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
)

// Keep the private key scoped to this client. Only its public thumbprint is
// passed to the provider for binding the Relay ticket at issuance.
type relayProofSigner struct {
	thumbprint string
	sign       func(ticket, target string, now int64) (string, error)
}

func proofDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func newRelayProofSigner() (relayProofSigner, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return relayProofSigner{}, err
	}
	encode := base64.RawURLEncoding.EncodeToString
	jwk := `{"crv":"Ed25519","kty":"OKP","x":"` + encode(pub) + `"}`
	header := encode([]byte(`{"alg":"EdDSA","typ":"dpop+jwt","jwk":` + jwk + `}`))
	return relayProofSigner{thumbprint: proofDigest(jwk), sign: func(ticket, target string, now int64) (string, error) {
		payload, err := json.Marshal(map[string]any{"htm": "POST", "htu": target, "iat": now, "jti": rand.Text(), "ath": proofDigest(ticket)})
		if err != nil {
			return "", err
		}
		input := header + "." + encode(payload)
		return input + "." + encode(ed25519.Sign(key, []byte(input))), nil
	}}, nil
}
