// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package ingest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	testTID = "5f0c2a8e-3b1d-4c6e-9a7f-2d4b6c8e0a13"
	testImg = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
)

var testNS = strings.Repeat("ab", 32)

type testKey struct {
	priv ed25519.PrivateKey
	kid  string
	v    *Verifier
}

func newTestKey(t *testing.T) *testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(base64.StdEncoding.EncodeToString(pub))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	return &testKey{priv: priv, kid: hex.EncodeToString(sum[:])[:16], v: v}
}

func part(t *testing.T, v interface{}) string {
	t.Helper()
	// encoding/json sorts map keys, as signing._json does
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// mint signs like deploy/signing.py mint; change edits header and claims first.
func (k *testKey) mint(t *testing.T, change func(h, c map[string]interface{})) string {
	t.Helper()
	now := time.Now().Unix()
	h := map[string]interface{}{"alg": "EdDSA", "kid": k.kid, "typ": tokenType}
	c := map[string]interface{}{
		"tid": testTID, "img": testImg, "ns": testNS, "dst": "images",
		"max": int64(1 << 30), "iat": now, "exp": now + 600,
	}
	if change != nil {
		change(h, c)
	}
	in := part(t, h) + "." + part(t, c)
	return in + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(k.priv, []byte(in)))
}

func TestVerify(t *testing.T) {
	k := newTestKey(t)
	other := newTestKey(t)
	now := time.Now().Unix()
	good := k.mint(t, nil)
	c, err := k.v.Verify(good, testTID)
	if err != nil || c.TID != testTID || c.Img != testImg || c.NS != testNS || c.Dst != "images" || c.Max != 1<<30 {
		t.Fatalf("valid token: %+v %v", c, err)
	}
	sig := strings.Split(good, ".")
	cases := map[string]string{
		"wrong type":      k.mint(t, func(h, _ map[string]interface{}) { h["typ"] = "JWT" }),
		"pin document":    k.mint(t, func(h, _ map[string]interface{}) { h["typ"] = "ulrmm-pins" }),
		"alg none":        k.mint(t, func(h, _ map[string]interface{}) { h["alg"] = "none" }),
		"alg HS256":       k.mint(t, func(h, _ map[string]interface{}) { h["alg"] = "HS256" }),
		"wrong kid":       k.mint(t, func(h, _ map[string]interface{}) { h["kid"] = "0000000000000000" }),
		"other key":       other.mint(t, func(h, _ map[string]interface{}) { h["kid"] = k.kid }),
		"expired":         k.mint(t, func(_, c map[string]interface{}) { c["exp"] = now - 61 }),
		"not yet valid":   k.mint(t, func(_, c map[string]interface{}) { c["iat"] = now + 301 }),
		"other transfer":  k.mint(t, func(_, c map[string]interface{}) { c["tid"] = testImg }),
		"no max":          k.mint(t, func(_, c map[string]interface{}) { delete(c, "max") }),
		"bad namespace":   k.mint(t, func(_, c map[string]interface{}) { c["ns"] = "corrupt/x" }),
		"bad destination": k.mint(t, func(_, c map[string]interface{}) { c["dst"] = "../etc" }),
		"float exp":       k.mint(t, func(_, c map[string]interface{}) { c["exp"] = float64(now) + 0.5 }),
		"unknown claim":   k.mint(t, func(_, c map[string]interface{}) { c["adm"] = true }),
		"oversized":       k.mint(t, func(_, c map[string]interface{}) { c["dst"] = strings.Repeat("a", maxToken) }),
		"padded":          sig[0] + "=." + sig[1] + "." + sig[2],
		"two parts":       sig[0] + "." + sig[1],
		"no signature":    sig[0] + "." + sig[1] + ".",
		"bad signature":   sig[0] + "." + sig[1] + "." + strings.Repeat("A", len(sig[2])),
		"swapped claims":  sig[0] + "." + part(t, map[string]interface{}{"tid": testTID}) + "." + sig[2],
		"empty":           "",
	}
	for name, token := range cases {
		if _, err := k.v.Verify(token, testTID); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// the token of another transfer is refused on this one's URL
	if _, err := k.v.Verify(good, testImg); err == nil {
		t.Error("token accepted for another transfer")
	}
	// exp within the 60 s leeway still counts
	if _, err := k.v.Verify(k.mint(t, func(_, c map[string]interface{}) { c["exp"] = now - 30 }), testTID); err != nil {
		t.Errorf("leeway: %v", err)
	}
	if len(cases["oversized"]) <= maxToken {
		t.Fatal("oversized token is not oversized")
	}
}

func TestNewVerifierRefusesBadKeys(t *testing.T) {
	for _, key := range []string{"", "!!", base64.StdEncoding.EncodeToString(make([]byte, 31))} {
		if _, err := NewVerifier(key); err == nil {
			t.Errorf("key %q accepted", key)
		}
	}
}

// A token minted by deploy/signing.py with the CI key; the Django test
// test_ingest.TestIngestToken mints the same string.
func TestVerifyPythonToken(t *testing.T) {
	raw, err := os.ReadFile("../../api/ulrmm/imaging/testdata/ingest_token_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		PubKey string `json:"pubkey"`
		Now    int64  `json:"now"`
		Token  string `json:"token"`
		Claims Claims `json:"claims"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(vec.PubKey)
	if err != nil {
		t.Fatal(err)
	}
	v.now = func() time.Time { return time.Unix(vec.Now, 0) }
	c, err := v.Verify(vec.Token, vec.Claims.TID)
	if err != nil || *c != vec.Claims {
		t.Fatalf("python token: %+v %v", c, err)
	}
	v.now = func() time.Time { return time.Unix(vec.Claims.Exp+61, 0) }
	if _, err := v.Verify(vec.Token, vec.Claims.TID); err == nil {
		t.Fatal("expired python token accepted")
	}
}
