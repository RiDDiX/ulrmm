// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package ingest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

const (
	tokenType = "ulrmm-ingest"
	maxToken  = 4096
	leeway    = 60
)

var (
	errToken  = errors.New("ingest token invalid")
	b64url    = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	uuidRe    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digestRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	destinRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	noPadding = base64.RawURLEncoding.Strict()
)

// Claims of a token from deploy/signing.py mint(..., typ="ulrmm-ingest").
type Claims struct {
	TID string `json:"tid"`
	// Sealed chunks may only enter the private staging namespace signed by Django.
	Domain string `json:"domain,omitempty"`
	Batch  bool   `json:"batch,omitempty"`
	Img    string `json:"img"`
	NS     string `json:"ns"`
	Dst    string `json:"dst"`
	Max    int64  `json:"max"`
	Iat    int64  `json:"iat"`
	Exp    int64  `json:"exp"`
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// Verifier checks ingest tokens offline with the key Django signs them with.
type Verifier struct {
	pub ed25519.PublicKey
	kid string
	now func() time.Time
}

func NewVerifier(pubB64 string) (*Verifier, error) {
	raw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("ingest_pubkey is not a base64 Ed25519 public key")
	}
	sum := sha256.Sum256(raw)
	return &Verifier{pub: ed25519.PublicKey(raw), kid: hex.EncodeToString(sum[:])[:16], now: time.Now}, nil
}

func decodePart(part string, v interface{}) ([]byte, error) {
	if !b64url.MatchString(part) {
		return nil, errToken
	}
	raw, err := noPadding.DecodeString(part)
	if err != nil {
		return nil, errToken
	}
	if v == nil {
		return raw, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.More() {
		return nil, errToken
	}
	return raw, nil
}

// Verify returns the claims of a token issued for transfer tid.
func (v *Verifier) Verify(token, tid string) (*Claims, error) {
	if len(token) > maxToken {
		return nil, errToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errToken
	}
	h := header{}
	if _, err := decodePart(parts[0], &h); err != nil {
		return nil, err
	}
	// EdDSA only: no "none", no HMAC with the public key as secret
	if h.Alg != "EdDSA" || h.Typ != tokenType || h.Kid != v.kid {
		return nil, errToken
	}
	sig, err := decodePart(parts[2], nil)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errToken
	}
	if !ed25519.Verify(v.pub, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, errToken
	}
	c := &Claims{}
	if _, err := decodePart(parts[1], c); err != nil {
		return nil, err
	}
	now := v.now().Unix()
	if c.TID != tid || !uuidRe.MatchString(c.TID) || !uuidRe.MatchString(c.Img) ||
		!digestRe.MatchString(c.NS) || !destinRe.MatchString(c.Dst) || c.Max <= 0 ||
		c.Exp < now-leeway || c.Iat > now+300 {
		return nil, errToken
	}
	return c, nil
}
