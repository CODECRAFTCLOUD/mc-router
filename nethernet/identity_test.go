package nethernet

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every key here is generated per test run: no real token or key is committed.

var (
	identKeysOnce           sync.Once
	identRSA, identOtherRSA *rsa.PrivateKey
	identCPK, identOtherCPK *ecdsa.PrivateKey
	identP256, identP521    *ecdsa.PrivateKey
	identFingerprintA       = "sha-256 CF:14:30:E1:94:92:52:CD:C0:82:76:FF:58:5E:4F:D4:6A:AA:C3:7D:CB:59:78:2F:B2:E4:E3:09:AF:79:64:EA"
	identFingerprintB       = "sha-256 0A:0B:0C:0D:94:92:52:CD:C0:82:76:FF:58:5E:4F:D4:6A:AA:C3:7D:CB:59:78:2F:B2:E4:E3:09:AF:79:64:EA"
	identStart              = time.Unix(1_800_000_000, 0)
	identLineRE             = regexp.MustCompile(`(?m)^a=identity:.*$`)
	identFingerprintLineRE  = regexp.MustCompile(`(?m)^a=fingerprint:[^\r\n]*`)
)

func identKeys(t *testing.T) {
	t.Helper()
	identKeysOnce.Do(func() {
		var err error
		identRSA, err = rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		identOtherRSA, err = rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		identCPK, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		identOtherCPK, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		identP256, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		identP521, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		require.NoError(t, err)
	})
}

type identClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *identClock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *identClock) add(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }

type identJWKS struct {
	srv     *httptest.Server
	fetches atomic.Int32
	down    atomic.Bool
	body    atomic.Pointer[[]byte]
}

func identServeJWKS(t *testing.T, keys map[string]crypto.PublicKey) *identJWKS {
	t.Helper()
	j := &identJWKS{}
	j.setKeys(keys)
	j.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		j.fetches.Add(1)
		if j.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(*j.body.Load())
	}))
	t.Cleanup(j.srv.Close)
	return j
}

// setKeys replaces the key set the JWKS serves (a Microsoft key rotation):
// RSA keys as Microsoft serves them today, EC keys as RFC 7518 §6.2 does.
func (j *identJWKS) setKeys(keys map[string]crypto.PublicKey) {
	var set struct {
		Keys []map[string]string `json:"keys"`
	}
	b64 := base64.RawURLEncoding.EncodeToString
	for kid, k := range keys {
		switch k := k.(type) {
		case *rsa.PublicKey:
			set.Keys = append(set.Keys, map[string]string{
				"kty": "RSA", "use": "sig", "kid": kid, "x5t": kid,
				"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes()),
			})
		case *ecdsa.PublicKey:
			size := (k.Curve.Params().BitSize + 7) / 8
			x, y := make([]byte, size), make([]byte, size)
			k.X.FillBytes(x)
			k.Y.FillBytes(y)
			set.Keys = append(set.Keys, map[string]string{
				"kty": "EC", "use": "sig", "kid": kid, "crv": k.Curve.Params().Name, "x": b64(x), "y": b64(y),
			})
		}
	}
	body, err := json.Marshal(set)
	if err != nil {
		panic(err)
	}
	j.body.Store(&body)
}

func identB64(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func identDefaultClaims(clock *identClock) map[string]any {
	der, err := x509.MarshalPKIXPublicKey(&identCPK.PublicKey)
	if err != nil {
		panic(err)
	}
	return map[string]any{
		"iss":   "https://authorization.franchise.minecraft-services.net/",
		"aud":   "api://auth-minecraft-services/multiplayer",
		"exp":   clock.now().Add(4 * time.Hour).Unix(),
		"xid":   "2535400000000001",
		"xname": "Synthetic Steve",
		"cpk":   base64.StdEncoding.EncodeToString(der),
	}
}

func identToken(header, claims map[string]any, key *rsa.PrivateKey) string {
	return identTokenAs("RS256", header, claims, key)
}

// identTokenAs signs a token as the JWS alg signAlg, whatever its header says.
func identTokenAs(signAlg string, header, claims map[string]any, key crypto.Signer) string {
	input := identB64(header) + "." + identB64(claims)
	return input + "." + identSign(signAlg, input, key)
}

// identSign is the base64url JWS signature of input as signAlg (RFC 7518 §3):
// RS* PKCS#1 v1.5, PS* PSS with a hash-sized salt, ES* fixed-size r||s.
func identSign(signAlg, input string, key crypto.Signer) string {
	h := map[string]crypto.Hash{"256": crypto.SHA256, "384": crypto.SHA384, "512": crypto.SHA512}[signAlg[2:]]
	d := h.New()
	d.Write([]byte(input))
	sum := d.Sum(nil)
	var sig []byte
	var err error
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if signAlg[:2] == "PS" {
			sig, err = rsa.SignPSS(rand.Reader, k, h, sum, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			sig, err = rsa.SignPKCS1v15(rand.Reader, k, h, sum)
		}
	case *ecdsa.PrivateKey:
		var r, s *big.Int
		r, s, err = ecdsa.Sign(rand.Reader, k, sum)
		size := (k.Curve.Params().BitSize + 7) / 8
		sig = make([]byte, 2*size)
		if err == nil {
			r.FillBytes(sig[:size])
			s.FillBytes(sig[size:])
		}
	}
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(sig)
}

// identCurveAlg is the ES alg RFC 7518 §3.4 pairs with key's curve.
func identCurveAlg(key *ecdsa.PrivateKey) string {
	return map[int]string{256: "ES256", 384: "ES384", 521: "ES512"}[key.Curve.Params().BitSize]
}

// identFingerprintsJWS signs the canonical JSON of the given "a=fingerprint" values
// (Mojang NetherNet onboarding guide §5.1 step 4) as a detached JWS: a correct
// signature for key's curve, under a header naming alg.
func identFingerprintsJWS(key *ecdsa.PrivateKey, alg string, fingerprints ...string) string {
	return identFingerprintsJWSHeader(key, map[string]any{"alg": alg}, fingerprints...)
}

// identFingerprintsJWSHeader is identFingerprintsJWS under any header.
func identFingerprintsJWSHeader(key *ecdsa.PrivateKey, h map[string]any, fingerprints ...string) string {
	type fp struct {
		Algorithm string `json:"algorithm"`
		Digest    string `json:"digest"`
	}
	var list []fp
	for _, f := range fingerprints {
		var a, d string
		for i := range f {
			if f[i] == ' ' {
				a, d = f[:i], f[i+1:]
				break
			}
		}
		list = append(list, fp{a, d})
	}
	payload, err := json.Marshal(map[string]any{"fingerprint": list})
	if err != nil {
		panic(err)
	}
	header := identB64(h)
	input := header + "." + base64.RawURLEncoding.EncodeToString(payload)
	return header + ".." + identSign(identCurveAlg(key), input, key)
}

func identEnvelope(token, fingerprints string) string {
	assertion, err := json.Marshal(map[string]string{"fingerprints": fingerprints, "token": token})
	if err != nil {
		panic(err)
	}
	env, err := json.Marshal(map[string]any{
		"assertion": string(assertion),
		"idp":       map[string]string{"domain": "authorization.franchise.minecraft-services.net", "protocol": "default"},
	})
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(env)
}

// identOffer is the redacted real Windows offer with a synthetic identity line
// and the given fingerprint.
func identOffer(t *testing.T, identityValue, fingerprint string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "offer-win-1.26.52.sdp"))
	require.NoError(t, err)
	sdp := identFingerprintLineRE.ReplaceAllString(string(raw), "a=fingerprint:"+fingerprint)
	return identLineRE.ReplaceAllString(sdp, "a=identity:"+identityValue+"\r")
}

type identFixture struct {
	clock *identClock
	jwks  *identJWKS
	v     *IdentityVerifier
}

func identSetup(t *testing.T) *identFixture {
	t.Helper()
	identKeys(t)
	clock := &identClock{t: identStart}
	jwks := identServeJWKS(t, map[string]crypto.PublicKey{"kid-1": &identRSA.PublicKey})
	return &identFixture{clock: clock, jwks: jwks, v: NewIdentityVerifier(jwks.srv.URL, jwks.srv.Client(), clock.now)}
}

func (f *identFixture) offer(t *testing.T, mutate func(header, claims map[string]any)) string {
	t.Helper()
	header := map[string]any{"alg": "RS256", "kid": "kid-1", "typ": "JWT"}
	claims := identDefaultClaims(f.clock)
	if mutate != nil {
		mutate(header, claims)
	}
	token := identToken(header, claims, identRSA)
	return identOffer(t, identEnvelope(token, identFingerprintsJWS(identCPK, "ES384", identFingerprintA)), identFingerprintA)
}

func TestIdentityAcceptsAValidOffer(t *testing.T) {
	f := identSetup(t)
	got, err := f.v.Verify(context.Background(), f.offer(t, nil))
	require.NoError(t, err)
	assert.Equal(t, Identity{XUID: "2535400000000001", Gamertag: "Synthetic Steve"}, got,
		"only what a consumer reads: XUID (wake limiter, API) and gamertag (API wake event)")
}

func TestIdentityAcceptsAnAudienceArray(t *testing.T) {
	f := identSetup(t)
	_, err := f.v.Verify(context.Background(), f.offer(t, func(_, c map[string]any) {
		c["aud"] = []string{"api://other", "api://auth-minecraft-services/multiplayer"}
	}))
	assert.NoError(t, err)
}

func TestIdentityAcceptsAnExpiryWithinTheSkew(t *testing.T) {
	f := identSetup(t)
	_, err := f.v.Verify(context.Background(), f.offer(t, func(_, c map[string]any) {
		c["exp"] = identStart.Add(-30 * time.Second).Unix()
	}))
	assert.NoError(t, err)
}

func TestIdentityRejectsAnExpiredToken(t *testing.T) {
	f := identSetup(t)
	_, err := f.v.Verify(context.Background(), f.offer(t, func(_, c map[string]any) {
		c["exp"] = identStart.Add(-61 * time.Second).Unix()
	}))
	assert.Error(t, err)
	_, err = f.v.Verify(context.Background(), f.offer(t, func(_, c map[string]any) { delete(c, "exp") }))
	assert.Error(t, err, "a token without exp never expires, so it is refused")
}

func TestIdentityRejectsAWrongIssuer(t *testing.T) {
	f := identSetup(t)
	for _, iss := range []string{"https://evil.example/", "https://authorization.franchise.minecraft-services.net", ""} {
		_, err := f.v.Verify(context.Background(), f.offer(t, func(_, c map[string]any) { c["iss"] = iss }))
		assert.Error(t, err, iss)
	}
}

func TestIdentityRejectsAWrongAudience(t *testing.T) {
	f := identSetup(t)
	for _, aud := range []any{"api://auth-minecraft-services/other", []string{"api://other"}, nil} {
		_, err := f.v.Verify(context.Background(), f.offer(t, func(_, c map[string]any) { c["aud"] = aud }))
		assert.Error(t, err, aud)
	}
}

func TestIdentityRejectsANoneOrHS256Algorithm(t *testing.T) {
	f := identSetup(t)
	claims := identDefaultClaims(f.clock)
	fps := identFingerprintsJWS(identCPK, "ES384", identFingerprintA)

	none := identB64(map[string]any{"alg": "none", "kid": "kid-1"}) + "." + identB64(claims) + "."
	_, err := f.v.Verify(context.Background(), identOffer(t, identEnvelope(none, fps), identFingerprintA))
	assert.Error(t, err, "alg none")

	// The classic confusion attack: HMAC keyed with the RSA public key.
	input := identB64(map[string]any{"alg": "HS256", "kid": "kid-1"}) + "." + identB64(claims)
	mac := hmac.New(sha256.New, x509.MarshalPKCS1PublicKey(&identRSA.PublicKey))
	mac.Write([]byte(input))
	hs := input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	_, err = f.v.Verify(context.Background(), identOffer(t, identEnvelope(hs, fps), identFingerprintA))
	assert.Error(t, err, "alg HS256")

	// A valid RS256 signature from the real key under a header naming another alg.
	rs512 := identToken(map[string]any{"alg": "RS512", "kid": "kid-1"}, claims, identRSA)
	_, err = f.v.Verify(context.Background(), identOffer(t, identEnvelope(rs512, fps), identFingerprintA))
	assert.Error(t, err, "alg RS512 header")
}

func TestIdentityRejectsATamperedToken(t *testing.T) {
	f := identSetup(t)
	header := map[string]any{"alg": "RS256", "kid": "kid-1"}
	token := identToken(header, identDefaultClaims(f.clock), identRSA)
	claims := identDefaultClaims(f.clock)
	claims["xname"] = "Someone Else"
	forged := identB64(header) + "." + identB64(claims) + token[identLastDot(token):] // original signature
	_, err := f.v.Verify(context.Background(), identOffer(t, identEnvelope(forged, identFingerprintsJWS(identCPK, "ES384", identFingerprintA)), identFingerprintA))
	assert.Error(t, err)
}

func identLastDot(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '.' {
			return i
		}
	}
	return -1
}

func TestIdentityRejectsATokenSignedByAnUnknownKey(t *testing.T) {
	f := identSetup(t)
	_, err := f.v.Verify(context.Background(), f.offer(t, nil)) // warms the cache
	require.NoError(t, err)
	require.EqualValues(t, 1, f.jwks.fetches.Load())
	f.clock.add(2 * time.Minute)

	token := identToken(map[string]any{"alg": "RS256", "kid": "kid-attacker"}, identDefaultClaims(f.clock), identOtherRSA)
	offer := identOffer(t, identEnvelope(token, identFingerprintsJWS(identCPK, "ES384", identFingerprintA)), identFingerprintA)
	_, err = f.v.Verify(context.Background(), offer)
	assert.Error(t, err)
	assert.EqualValues(t, 2, f.jwks.fetches.Load(), "an unknown kid refetches once")

	_, err = f.v.Verify(context.Background(), offer)
	assert.Error(t, err)
	assert.EqualValues(t, 2, f.jwks.fetches.Load(), "at most one refetch a minute")

	// A known kid with the attacker's signature also fails.
	token = identToken(map[string]any{"alg": "RS256", "kid": "kid-1"}, identDefaultClaims(f.clock), identOtherRSA)
	_, err = f.v.Verify(context.Background(), identOffer(t, identEnvelope(token, identFingerprintsJWS(identCPK, "ES384", identFingerprintA)), identFingerprintA))
	assert.Error(t, err)
}

func TestIdentityRejectsFingerprintsForAnotherOffer(t *testing.T) {
	f := identSetup(t)
	token := identToken(map[string]any{"alg": "RS256", "kid": "kid-1"}, identDefaultClaims(f.clock), identRSA)
	// The JWS is valid for fingerprint A; the offer carries fingerprint B.
	_, err := f.v.Verify(context.Background(), identOffer(t, identEnvelope(token, identFingerprintsJWS(identCPK, "ES384", identFingerprintA)), identFingerprintB))
	assert.Error(t, err)
}

func TestIdentityRejectsFingerprintsSignedByAnotherKey(t *testing.T) {
	f := identSetup(t)
	token := identToken(map[string]any{"alg": "RS256", "kid": "kid-1"}, identDefaultClaims(f.clock), identRSA)
	_, err := f.v.Verify(context.Background(), identOffer(t, identEnvelope(token, identFingerprintsJWS(identOtherCPK, "ES384", identFingerprintA)), identFingerprintA))
	assert.Error(t, err, "the JWS must be signed by the token's cpk")
}

// identCPKClaim is a cpk claim for pub: base64 DER (PKIX), as the auth service sends it.
func identCPKClaim(pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// Guide §5.1 step 5: the alg is read from each JWS header. The token's alg must
// be RS*, PS* or ES* and fit the JWKS key its kid names; the fingerprints' alg
// must be the ES* of the cpk's curve (RFC 7518 §3.4). want is the refusal
// reason, "" for accepted.
func TestIdentityAlgMustFitTheKey(t *testing.T) {
	identKeys(t)
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	cases := []struct {
		name     string
		alg, kid string // the token header
		signAlg  string // how the token is really signed
		signer   crypto.Signer
		cpk      crypto.PublicKey
		fpKey    *ecdsa.PrivateKey
		fpAlg    string
		want     string
	}{
		{"today's client: RS256 token, P-384 cpk, ES384 fingerprints", "RS256", "rsa", "RS256", identRSA, &identCPK.PublicKey, identCPK, "ES384", ""},
		{"RS384 token", "RS384", "rsa", "RS384", identRSA, &identCPK.PublicKey, identCPK, "ES384", ""},
		{"RS512 token", "RS512", "rsa", "RS512", identRSA, &identCPK.PublicKey, identCPK, "ES384", ""},
		{"PS256 token", "PS256", "rsa", "PS256", identRSA, &identCPK.PublicKey, identCPK, "ES384", ""},
		{"PS384 token", "PS384", "rsa", "PS384", identRSA, &identCPK.PublicKey, identCPK, "ES384", ""},
		{"PS512 token", "PS512", "rsa", "PS512", identRSA, &identCPK.PublicKey, identCPK, "ES384", ""},
		{"ES256 token, P-256 key", "ES256", "ec256", "ES256", identP256, &identCPK.PublicKey, identCPK, "ES384", ""},
		{"ES384 token, P-384 key", "ES384", "ec384", "ES384", identOtherCPK, &identCPK.PublicKey, identCPK, "ES384", ""},
		{"ES512 token, P-521 key", "ES512", "ec521", "ES512", identP521, &identCPK.PublicKey, identCPK, "ES384", ""},
		{"P-256 cpk, ES256 fingerprints", "RS256", "rsa", "RS256", identRSA, &identP256.PublicKey, identP256, "ES256", ""},
		{"P-521 cpk, ES512 fingerprints", "RS256", "rsa", "RS256", identRSA, &identP521.PublicKey, identP521, "ES512", ""},

		{"RS256 header over an EC key", "RS256", "ec256", "ES256", identP256, &identCPK.PublicKey, identCPK, "ES384", "token_alg"},
		{"PS256 header over an EC key", "PS256", "ec384", "ES384", identOtherCPK, &identCPK.PublicKey, identCPK, "ES384", "token_alg"},
		{"ES256 header over an RSA key", "ES256", "rsa", "RS256", identRSA, &identCPK.PublicKey, identCPK, "ES384", "token_alg"},
		{"ES384 header over a P-256 key", "ES384", "ec256", "ES256", identP256, &identCPK.PublicKey, identCPK, "ES384", "token_alg"},
		{"ES256 header over a P-384 key", "ES256", "ec384", "ES384", identOtherCPK, &identCPK.PublicKey, identCPK, "ES384", "token_alg"},
		{"lower-case rs256", "rs256", "rsa", "RS256", identRSA, &identCPK.PublicKey, identCPK, "ES384", "token_alg"},
		{"EdDSA token", "EdDSA", "rsa", "RS256", identRSA, &identCPK.PublicKey, identCPK, "ES384", "token_alg"},
		{"RS512 header, RS256 signature", "RS512", "rsa", "RS256", identRSA, &identCPK.PublicKey, identCPK, "ES384", "token_sig"},
		{"PS256 header, RS256 signature", "PS256", "rsa", "RS256", identRSA, &identCPK.PublicKey, identCPK, "ES384", "token_sig"},
		{"RS256 header, PS256 signature", "RS256", "rsa", "PS256", identRSA, &identCPK.PublicKey, identCPK, "ES384", "token_sig"},
		{"ES256 token signed by another P-256 key", "ES256", "ec256", "ES256", identStrangerP256(t), &identCPK.PublicKey, identCPK, "ES384", "token_sig"},

		{"ES384 fingerprints over a P-256 cpk", "RS256", "rsa", "RS256", identRSA, &identP256.PublicKey, identP256, "ES384", "fp_alg"},
		{"ES256 fingerprints over a P-384 cpk", "RS256", "rsa", "RS256", identRSA, &identCPK.PublicKey, identCPK, "ES256", "fp_alg"},
		{"ES512 fingerprints over a P-384 cpk", "RS256", "rsa", "RS256", identRSA, &identCPK.PublicKey, identCPK, "ES512", "fp_alg"},
		{"RS256 fingerprints", "RS256", "rsa", "RS256", identRSA, &identCPK.PublicKey, identCPK, "RS256", "fp_alg"},
		{"none fingerprints", "RS256", "rsa", "RS256", identRSA, &identCPK.PublicKey, identCPK, "none", "fp_alg"},
		{"HS256 fingerprints", "RS256", "rsa", "RS256", identRSA, &identCPK.PublicKey, identCPK, "HS256", "fp_alg"},
		{"fingerprints signed by another key", "RS256", "rsa", "RS256", identRSA, &identCPK.PublicKey, identOtherCPK, "ES384", "fp_sig"},
		{"P-224 cpk", "RS256", "rsa", "RS256", identRSA, &p224.PublicKey, identP256, "ES256", "cpk"},
		{"RSA cpk", "RS256", "rsa", "RS256", identRSA, &identOtherRSA.PublicKey, identCPK, "ES384", "cpk"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := identSetup(t)
			f.jwks.setKeys(map[string]crypto.PublicKey{"rsa": &identRSA.PublicKey, "ec256": &identP256.PublicKey,
				"ec384": &identOtherCPK.PublicKey, "ec521": &identP521.PublicKey})
			claims := identDefaultClaims(f.clock)
			claims["cpk"] = identCPKClaim(c.cpk)
			token := identTokenAs(c.signAlg, map[string]any{"alg": c.alg, "kid": c.kid}, claims, c.signer)
			fps := identFingerprintsJWS(c.fpKey, c.fpAlg, identFingerprintA)
			got, err := f.v.Verify(context.Background(), identOffer(t, identEnvelope(token, fps), identFingerprintA))
			if c.want == "" {
				require.NoError(t, err)
				assert.Equal(t, "2535400000000001", got.XUID)
				return
			}
			require.ErrorIs(t, err, errIdentity)
			assert.Equal(t, c.want, refusalReason(err))
		})
	}
}

// identStrangerP256 is a P-256 key that is not the one the JWKS serves as ec256.
func identStrangerP256(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

// Every refusal carries one of the fixed reasons; none and HS256 tokens are
// refused on their alg before any key is fetched.
func TestIdentityRefusalReasons(t *testing.T) {
	f := identSetup(t)
	claims := identDefaultClaims(f.clock)
	fps := identFingerprintsJWS(identCPK, "ES384", identFingerprintA)
	reason := func(offer string) string {
		t.Helper()
		_, err := f.v.Verify(context.Background(), offer)
		require.ErrorIs(t, err, errIdentity)
		return refusalReason(err)
	}

	none := identB64(map[string]any{"alg": "none", "kid": "kid-1"}) + "." + identB64(claims) + "."
	assert.Equal(t, "token_alg", reason(identOffer(t, identEnvelope(none, fps), identFingerprintA)))
	input := identB64(map[string]any{"alg": "HS256", "kid": "kid-1"}) + "." + identB64(claims)
	mac := hmac.New(sha256.New, x509.MarshalPKCS1PublicKey(&identRSA.PublicKey))
	mac.Write([]byte(input))
	hs := input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	assert.Equal(t, "token_alg", reason(identOffer(t, identEnvelope(hs, fps), identFingerprintA)))
	assert.EqualValues(t, 0, f.jwks.fetches.Load(), "an alg outside the allowlist never reaches the JWKS")

	assert.Equal(t, "missing", reason(identLineRE.ReplaceAllString(f.offer(t, nil), "a=ice-options:trickle\r")))
	assert.Equal(t, "missing", reason(identOffer(t, "bm90LWEtdG9rZW4=", identFingerprintA)))
	assert.Equal(t, "claims", reason(f.offer(t, func(_, c map[string]any) { c["iss"] = "https://evil.example/" })))
	assert.Equal(t, "claims", reason(f.offer(t, func(_, c map[string]any) { c["exp"] = identStart.Add(-time.Hour).Unix() })))
	assert.Equal(t, "token_sig", reason(f.offer(t, func(h, _ map[string]any) { h["kid"] = "kid-unknown" })))
	// Claims that do not decode passed Microsoft's signature: a real token
	// refused on content, so claims, not the malformed a bot fills for free.
	signedJunk := identB64(map[string]any{"alg": "RS256", "kid": "kid-1"}) + "." + base64.RawURLEncoding.EncodeToString([]byte("not json"))
	signedJunk += "." + identSign("RS256", signedJunk, identRSA)
	assert.Equal(t, "claims", reason(identOffer(t, identEnvelope(signedJunk, fps), identFingerprintA)))

	// A token or JWS that does not parse is malformed, never an alg refusal.
	good := identToken(map[string]any{"alg": "RS256", "kid": "kid-1"}, claims, identRSA)
	notJSON := base64.RawURLEncoding.EncodeToString([]byte("not json"))
	for name, tok := range map[string]string{
		"two segments":            good[:identLastDot(good)],
		"header not base64url":    "!!!" + good[strings.IndexByte(good, '.'):],
		"header not JSON":         notJSON + good[strings.IndexByte(good, '.'):],
		"signature not base64url": good[:identLastDot(good)+1] + "!!!",
	} {
		assert.Equal(t, "malformed", reason(identOffer(t, identEnvelope(tok, fps), identFingerprintA)), name)
	}
	attached := fps[:identLastDot(fps)-1] + ".eyJ4IjoxfQ" + fps[identLastDot(fps):]
	for name, jws := range map[string]string{
		"fingerprints of two segments":   fps[:identLastDot(fps)],
		"fingerprints with a payload":    attached,
		"fingerprints header not JSON":   notJSON + fps[strings.IndexByte(fps, '.'):],
		"fingerprints sig not base64url": fps[:identLastDot(fps)+1] + "!!!",
	} {
		assert.Equal(t, "malformed", reason(identOffer(t, identEnvelope(good, jws), identFingerprintA)), name)
	}

	// RFC 7515 §4.1.11: a crit header this verifier does not understand is refused.
	assert.Equal(t, "token_alg", reason(f.offer(t, func(h, _ map[string]any) { h["crit"] = []string{"exp"} })))
	critFPs := identFingerprintsJWSHeader(identCPK, map[string]any{"alg": "ES384", "crit": []string{"x"}, "x": 1}, identFingerprintA)
	assert.Equal(t, "fp_alg", reason(identOffer(t, identEnvelope(good, critFPs), identFingerprintA)))
}

// With no signing keys loaded every refusal is no_keys, not a forged signature.
func TestIdentityNoKeysReason(t *testing.T) {
	f := identSetup(t)
	f.jwks.down.Store(true)
	_, err := f.v.Verify(context.Background(), f.offer(t, nil))
	require.ErrorIs(t, err, ErrNoSigningKeys)
	assert.Equal(t, "no_keys", refusalReason(err))
}

// Signature bytes are the sender's choice: a wrong length is refused, never
// sliced (a panic would take the router pod down), and PS* needs the salt
// length RFC 7518 §3.5 fixes (the hash length).
func TestIdentityRefusesBadSignatureBytes(t *testing.T) {
	f := identSetup(t)
	f.jwks.setKeys(map[string]crypto.PublicKey{"rsa": &identRSA.PublicKey, "ec256": &identP256.PublicKey, "ec521": &identP521.PublicKey})
	claims := identDefaultClaims(f.clock)
	withSig := func(jws string, sig []byte) string {
		return jws[:identLastDot(jws)+1] + base64.RawURLEncoding.EncodeToString(sig)
	}
	// padS is a valid r||s with a zero byte before s: the same r and s values
	// in a non-canonical length, which only the exact-length check refuses.
	padS := func(sig []byte) []byte {
		half := len(sig) / 2
		return append(append(append([]byte{}, sig[:half]...), 0), sig[half:]...)
	}
	realSig := func(jws string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(jws[identLastDot(jws)+1:])
		require.NoError(t, err)
		return b
	}
	rs := identTokenAs("RS256", map[string]any{"alg": "RS256", "kid": "rsa"}, claims, identRSA)
	es256 := identTokenAs("ES256", map[string]any{"alg": "ES256", "kid": "ec256"}, claims, identP256)
	es512 := identTokenAs("ES512", map[string]any{"alg": "ES512", "kid": "ec521"}, claims, identP521)
	fps := identFingerprintsJWS(identCPK, "ES384", identFingerprintA)
	pss := func(salt int) string {
		input := identB64(map[string]any{"alg": "PS256", "kid": "rsa"}) + "." + identB64(claims)
		sum := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPSS(rand.Reader, identRSA, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: salt})
		require.NoError(t, err)
		return withSig(input+".x", sig)
	}
	require.NotPanics(t, func() {
		_, err := f.v.Verify(context.Background(), identOffer(t, identEnvelope(pss(32), fps), identFingerprintA))
		require.NoError(t, err, "control: PS256 with a 32-byte salt verifies")
	})
	for _, c := range []struct{ name, token, fps, want string }{
		{"fingerprints signature of 10 bytes", rs, withSig(fps, make([]byte, 10)), "fp_sig"},
		{"empty fingerprints signature", rs, withSig(fps, nil), "fp_sig"},
		{"fingerprints signature of 95 bytes", rs, withSig(fps, realSig(fps)[:95]), "fp_sig"},
		{"fingerprints signature of 97 bytes, r||0x00||s", rs, withSig(fps, padS(realSig(fps))), "fp_sig"},
		{"ES256 token signature of 10 bytes", withSig(es256, make([]byte, 10)), fps, "token_sig"},
		{"empty ES256 token signature", withSig(es256, nil), fps, "token_sig"},
		{"ES512 token signature of 131 bytes", withSig(es512, realSig(es512)[:131]), fps, "token_sig"},
		{"ES512 token signature of 133 bytes, r||0x00||s", withSig(es512, padS(realSig(es512))), fps, "token_sig"},
		{"ES256 token signature of 65 bytes, r||0x00||s", withSig(es256, padS(realSig(es256))), fps, "token_sig"},
		{"RS256 token signature of 10 bytes", withSig(rs, make([]byte, 10)), fps, "token_sig"},
		{"empty RS256 token signature", withSig(rs, nil), fps, "token_sig"},
		{"PS256 token with a 20-byte salt", pss(20), fps, "token_sig"},
		{"PS256 token with the largest salt", pss(rsa.PSSSaltLengthAuto), fps, "token_sig"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var err error
			require.NotPanics(t, func() {
				_, err = f.v.Verify(context.Background(), identOffer(t, identEnvelope(c.token, c.fps), identFingerprintA))
			})
			require.ErrorIs(t, err, errIdentity)
			assert.Equal(t, c.want, refusalReason(err))
		})
	}
}

// The refusal line is sampled like the limiter's own (one per
// refusalLogEvery, carrying how many it held back); the counter stays exact.
func TestIdentityRefusalLogIsSampled(t *testing.T) {
	hook := logrustest.NewGlobal()
	t.Cleanup(func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) })
	lines := func(msg string) []*logrus.Entry {
		var out []*logrus.Entry
		for _, e := range hook.AllEntries() {
			if e.Message == msg {
				out = append(out, e)
			}
		}
		return out
	}
	var mu sync.Mutex
	at := time.Unix(1_800_000_000, 0)
	clock := func(s *SignalServer) {
		s.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return at }
	}
	advance := func(d time.Duration) { mu.Lock(); at = at.Add(d); mu.Unlock() }

	f := newSigFixture(t)
	f.asleep()
	addr := f.serve(t, 19132, clock)
	bad := f.ident.offer(t, func(h, _ map[string]any) { h["alg"] = "HS256" })
	join := func() {
		resp, _ := sigDo(t, addr, sigReq{body: bad})
		require.NotNil(t, resp)
		require.Equal(t, http.StatusForbidden, resp.StatusCode)
	}
	for range 3 {
		join()
	}
	assert.Equal(t, 3.0, testutil.ToFloat64(f.metrics.IdentityRefusals.WithLabelValues("token_alg")), "every refusal counted")
	got := lines("nethernet: join refused before wake")
	require.Len(t, got, 1, "one line per second")
	assert.Equal(t, logrus.InfoLevel, got[0].Level)
	assert.Equal(t, "token_alg", got[0].Data["reason"])

	advance(time.Second)
	join()
	got = lines("nethernet: join refused before wake")
	require.Len(t, got, 2)
	assert.Equal(t, 2, got[1].Data["suppressed"], "the next line says how many it held back")

	advance(time.Second)
	join()
	got = lines("nethernet: join refused before wake")
	require.Len(t, got, 3)
	assert.Equal(t, 0, got[2].Data["suppressed"], "a logged line resets the held-back count")
	assert.Equal(t, 5.0, testutil.ToFloat64(f.metrics.IdentityRefusals.WithLabelValues("token_alg")))

	t.Run("under attack", func(t *testing.T) {
		hook.Reset()
		b := newBotFixture(t, true)
		b.bot.Guard.ForceAttackForTest(sigServer)
		addr := b.serve(t, 19132, clock)
		for range 3 {
			resp, _ := sigDo(t, addr, sigReq{body: bad})
			require.NotNil(t, resp)
			require.Equal(t, http.StatusForbidden, resp.StatusCode)
		}
		assert.Equal(t, 3.0, testutil.ToFloat64(b.metrics.IdentityRefusals.WithLabelValues("token_alg")))
		assert.Len(t, lines("nethernet: join refused under a bot attack"), 1)
	})
}

// nethernet_identity_refusals_total counts each refused join once, by reason,
// on the wake path and under a bot attack.
func TestIdentityRefusalsAreCountedByReason(t *testing.T) {
	count := func(m *Metrics, reason string) float64 {
		return testutil.ToFloat64(m.IdentityRefusals.WithLabelValues(reason))
	}
	t.Run("wake", func(t *testing.T) {
		f := newSigFixture(t)
		f.opts.WakeHold = 200 * time.Millisecond // the verified join below is never ready
		f.asleep()
		addr := f.serve(t, 19132)
		for _, offer := range []string{
			identLineRE.ReplaceAllString(f.validOffer(t), "a=ice-options:trickle\r"),
			f.ident.offer(t, func(h, _ map[string]any) { h["alg"] = "HS256" }),
			f.ident.offer(t, func(h, _ map[string]any) { h["alg"] = "none" }),
		} {
			resp, _ := sigDo(t, addr, sigReq{body: offer})
			require.NotNil(t, resp)
			require.Equal(t, http.StatusForbidden, resp.StatusCode)
		}
		assert.Equal(t, 1.0, count(f.metrics, "missing"))
		assert.Equal(t, 2.0, count(f.metrics, "token_alg"))
		assert.Equal(t, 2, testutil.CollectAndCount(f.metrics.IdentityRefusals), "no other reason counted")

		resp, _ := sigDo(t, addr, sigReq{body: f.validOffer(t)})
		require.NotNil(t, resp)
		assert.Equal(t, []float64{1, 2}, []float64{count(f.metrics, "missing"), count(f.metrics, "token_alg")},
			"a verified join counts nothing")
		assert.Equal(t, 2, testutil.CollectAndCount(f.metrics.IdentityRefusals))
	})
	t.Run("under attack", func(t *testing.T) {
		f := newBotFixture(t, true)
		f.bot.Guard.ForceAttackForTest(sigServer)
		addr := f.serve(t, 19132)
		resp, _ := sigDo(t, addr, sigReq{body: f.ident.offer(t, func(h, _ map[string]any) { h["alg"] = "HS256" })})
		require.NotNil(t, resp)
		require.Equal(t, http.StatusForbidden, resp.StatusCode)
		assert.Equal(t, 1.0, count(f.metrics, "token_alg"))
		assert.Equal(t, 1, testutil.CollectAndCount(f.metrics.IdentityRefusals))
	})
}

func TestIdentityRejectsAnAttachedPayload(t *testing.T) {
	f := identSetup(t)
	token := identToken(map[string]any{"alg": "RS256", "kid": "kid-1"}, identDefaultClaims(f.clock), identRSA)
	jws := identFingerprintsJWS(identCPK, "ES384", identFingerprintA)
	attached := jws[:identLastDot(jws)-1] + ".eyJ4IjoxfQ" + jws[identLastDot(jws):]
	_, err := f.v.Verify(context.Background(), identOffer(t, identEnvelope(token, attached), identFingerprintA))
	assert.Error(t, err)
}

func TestIdentityRejectsAMissingIdentityLine(t *testing.T) {
	f := identSetup(t)
	offer := identLineRE.ReplaceAllString(f.offer(t, nil), "a=extmap-allow-mixed\r")
	_, err := f.v.Verify(context.Background(), offer)
	assert.Error(t, err)
	assert.EqualValues(t, 0, f.jwks.fetches.Load(), "a request without identity never reaches the JWKS")
}

func TestIdentityRejectsGarbageIdentity(t *testing.T) {
	f := identSetup(t)
	for _, v := range []string{"", "!!!", base64.StdEncoding.EncodeToString([]byte("{}")),
		base64.StdEncoding.EncodeToString([]byte(`{"assertion":"{\"token\":\"a.b.c\",\"fingerprints\":\"x..y\"}"}`))} {
		_, err := f.v.Verify(context.Background(), identOffer(t, v, identFingerprintA))
		assert.Error(t, err, v)
	}
}

func TestIdentityRejectsAMissingPlayer(t *testing.T) {
	f := identSetup(t)
	_, err := f.v.Verify(context.Background(), f.offer(t, func(_, c map[string]any) { delete(c, "xid") }))
	assert.Error(t, err)
}

func TestIdentityUsesCachedKeysWhenTheJWKSIsDown(t *testing.T) {
	f := identSetup(t)
	_, err := f.v.Verify(context.Background(), f.offer(t, nil))
	require.NoError(t, err)

	f.jwks.down.Store(true)
	f.clock.add(2 * time.Minute)
	// An unknown kid forces a refetch, which fails...
	token := identToken(map[string]any{"alg": "RS256", "kid": "kid-new"}, identDefaultClaims(f.clock), identOtherRSA)
	_, err = f.v.Verify(context.Background(), identOffer(t, identEnvelope(token, identFingerprintsJWS(identCPK, "ES384", identFingerprintA)), identFingerprintA))
	assert.Error(t, err)
	assert.EqualValues(t, 2, f.jwks.fetches.Load())

	// ...and the cached key still verifies.
	_, err = f.v.Verify(context.Background(), f.offer(t, nil))
	assert.NoError(t, err)
}

func TestIdentityErrorsWithNoKeysAtAll(t *testing.T) {
	f := identSetup(t)
	f.jwks.down.Store(true)
	_, err := f.v.Verify(context.Background(), f.offer(t, nil))
	assert.Error(t, err)
}

func TestIdentityRejectsTwoIdentityLines(t *testing.T) {
	f := identSetup(t)
	offer := identLineRE.ReplaceAllStringFunc(f.offer(t, nil), func(l string) string {
		// The garbage line comes first, so "last line wins" would accept the offer.
		return "a=identity:" + base64.StdEncoding.EncodeToString([]byte("{}")) + "\r\n" + l
	})
	_, err := f.v.Verify(context.Background(), offer)
	assert.Error(t, err, "an ambiguous offer is refused, whichever line is valid")
}

func TestIdentityRejectsAFingerprintsHeaderThatIsNotES384(t *testing.T) {
	f := identSetup(t)
	token := identToken(map[string]any{"alg": "RS256", "kid": "kid-1"}, identDefaultClaims(f.clock), identRSA)
	// A correct P-384/SHA-384 signature under a header that claims ES256.
	jws := identFingerprintsJWS(identCPK, "ES256", identFingerprintA)
	_, err := f.v.Verify(context.Background(), identOffer(t, identEnvelope(token, jws), identFingerprintA))
	assert.Error(t, err)
}

// R35: a JWKS fetch is shared state and must not die with one player's request.
func TestIdentityACancelledRequestDoesNotBlockTheNextFetch(t *testing.T) {
	f := identSetup(t)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = f.v.Verify(cancelled, f.offer(t, nil)) // a player who hung up, on a cold replica

	f.clock.add(10 * time.Second) // well inside the minute
	_, err := f.v.Verify(context.Background(), f.offer(t, nil))
	assert.NoError(t, err, "the next player still verifies")
}

func TestIdentityRetriesSoonerWithNoKeys(t *testing.T) {
	f := identSetup(t)
	f.jwks.down.Store(true)
	_, err := f.v.Verify(context.Background(), f.offer(t, nil))
	assert.Error(t, err)
	assert.EqualValues(t, 1, f.jwks.fetches.Load())

	f.clock.add(4 * time.Second)
	_, err = f.v.Verify(context.Background(), f.offer(t, nil))
	assert.Error(t, err)
	assert.EqualValues(t, 1, f.jwks.fetches.Load(), "an empty cache still waits 5 s between fetches")

	f.jwks.down.Store(false)
	f.clock.add(time.Second)
	_, err = f.v.Verify(context.Background(), f.offer(t, nil))
	assert.NoError(t, err, "with no keys the retry comes after 5 s, not a minute")
	assert.EqualValues(t, 2, f.jwks.fetches.Load())
}

func TestIdentityRefreshKeepsCachedKeysOnFailure(t *testing.T) {
	f := identSetup(t)
	require.NoError(t, f.v.Refresh(context.Background()))
	assert.EqualValues(t, 1, f.jwks.fetches.Load())

	f.jwks.down.Store(true)
	assert.Error(t, f.v.Refresh(context.Background()))
	assert.EqualValues(t, 2, f.jwks.fetches.Load(), "Refresh fetches now, whatever the refetch limit")
	_, err := f.v.Verify(context.Background(), f.offer(t, nil))
	assert.NoError(t, err, "the cached key still verifies")
}

func TestIdentityRefreshPicksUpARotatedKey(t *testing.T) {
	f := identSetup(t)
	_, err := f.v.Verify(context.Background(), f.offer(t, nil)) // warms the cache with kid-1
	require.NoError(t, err)

	f.jwks.setKeys(map[string]crypto.PublicKey{"kid-2": &identOtherRSA.PublicKey}) // kid-1 rotated out
	require.NoError(t, f.v.Refresh(context.Background()))                          // inside the minute

	token := identToken(map[string]any{"alg": "RS256", "kid": "kid-2"}, identDefaultClaims(f.clock), identOtherRSA)
	_, err = f.v.Verify(context.Background(), identOffer(t, identEnvelope(token, identFingerprintsJWS(identCPK, "ES384", identFingerprintA)), identFingerprintA))
	assert.NoError(t, err, "the new key verifies")
	_, err = f.v.Verify(context.Background(), f.offer(t, nil))
	assert.Error(t, err, "a key Microsoft removed is no longer trusted")
}

// N-1: the empty-cache floor is measured from the end of a fetch, so callers
// queued behind a slow failed fetch do not each repeat it.
func TestIdentityQueuedCallersDoNotRepeatASlowFailedFetch(t *testing.T) {
	f := identSetup(t)
	var fetches atomic.Int32
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		f.clock.add(6 * time.Second) // the fetch outlasts the 5 s floor
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	t.Cleanup(slow.Close)
	v := NewIdentityVerifier(slow.URL, slow.Client(), f.clock.now)

	_, err := v.Verify(context.Background(), f.offer(t, nil))
	assert.Error(t, err)
	_, err = v.Verify(context.Background(), f.offer(t, nil)) // the caller that queued behind it
	assert.Error(t, err)
	assert.EqualValues(t, 1, fetches.Load(), "the second caller sees a fresh fetch and does not repeat it")
}

// N-1, the re-review's P2 shape on the real clock: three callers against a JWKS
// that never answers all return when the one 10 s fetch times out.
func TestIdentityConcurrentCallersShareOneHangingFetch(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the 10 s fetch timeout")
	}
	f := identSetup(t)
	var fetches atomic.Int32
	release := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		<-release
	}))
	t.Cleanup(hang.Close)
	t.Cleanup(func() { close(release) }) // runs first, so Close does not wait on the handler
	v := NewIdentityVerifier(hang.URL, hang.Client(), time.Now)

	offer := f.offer(t, nil)
	start := time.Now()
	var wg sync.WaitGroup
	took := make([]time.Duration, 3)
	for i := range took {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second) // B3's hold
			defer cancel()
			_, _ = v.Verify(ctx, offer)
			took[i] = time.Since(start)
		}()
	}
	wg.Wait()
	for i, d := range took {
		assert.Less(t, d, 13*time.Second, "caller %d", i)
	}
	assert.EqualValues(t, 1, fetches.Load())
}

// ErrNoSigningKeys is told apart from a refusal (Ruling 6 lets those joins
// through) and still matches errIdentity for callers that refuse on any error.
func TestIdentityNoKeysIsErrNoSigningKeys(t *testing.T) {
	f := identSetup(t)
	var loaded []bool
	f.v.OnKeys = func(ok bool) { loaded = append(loaded, ok) }
	f.jwks.down.Store(true)
	_, err := f.v.Verify(context.Background(), f.offer(t, nil))
	assert.ErrorIs(t, err, ErrNoSigningKeys)
	assert.ErrorIs(t, err, errIdentity)

	f.jwks.down.Store(false)
	f.clock.add(10 * time.Second)
	require.NoError(t, f.v.Refresh(context.Background()))
	_, err = f.v.Verify(context.Background(), identLineRE.ReplaceAllString(f.offer(t, nil), "a=identity:bm90LWEtdG9rZW4=\r"))
	assert.ErrorIs(t, err, errIdentity)
	assert.NotErrorIs(t, err, ErrNoSigningKeys, "a forged identity is a refusal, not missing keys")
	assert.Equal(t, []bool{false, true}, loaded, "every fetch reports whether keys are loaded")
}
