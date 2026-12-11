package nethernet

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	_ "crypto/sha256" // crypto.SHA256.New
	_ "crypto/sha512" // crypto.SHA384.New, crypto.SHA512.New
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

const (
	identityIssuer   = "https://authorization.franchise.minecraft-services.net/"
	identityAudience = "api://auth-minecraft-services/multiplayer"
	identitySkew     = 60 * time.Second
	jwksRefetchEvery = time.Minute      // unknown-kid refetch limit while keys are cached
	jwksRetryEmpty   = 5 * time.Second  // retry floor while no keys are cached (R35)
	jwksFetchTimeout = 10 * time.Second // a fetch's own bound, whatever the caller's ctx
)

var errIdentity = errors.New("identity rejected")

// The reason label of nethernet_identity_refusals_total, one per refusal.
const (
	refusalMissing   = "missing"   // no usable a=identity, a=fingerprint or assertion
	refusalMalformed = "malformed" // the token or the fingerprints JWS does not parse (checked before any signature)
	refusalNoKeys    = "no_keys"   // no Microsoft signing keys loaded: real players are refused too
	refusalTokenAlg  = "token_alg" // the token's alg is not allowed, does not fit its key, or it has crit
	refusalTokenSig  = "token_sig" // the token's signature does not verify, or its key is unknown
	refusalClaims    = "claims"    // signed claims that do not decode, or iss, aud, exp, xid or xname
	refusalCPK       = "cpk"       // the cpk claim is not a P-256, P-384 or P-521 key
	refusalFPAlg     = "fp_alg"    // the fingerprints' alg is not the ES* of the cpk's curve, or it has crit
	refusalFPSig     = "fp_sig"    // the fingerprints' JWS does not verify for this offer
)

// identityRefusal is every Verify error: it matches errIdentity and carries
// the reason it is counted under.
type identityRefusal struct{ reason, msg string }

func (e *identityRefusal) Error() string { return "identity rejected: " + e.msg }
func (e *identityRefusal) Unwrap() error { return errIdentity }

func identityErr(reason, msg string) error { return &identityRefusal{reason, msg} }

// refusalReason is the counter label of a Verify error.
func refusalReason(err error) string {
	if r, ok := errors.AsType[*identityRefusal](err); ok {
		return r.reason
	}
	return refusalMissing
}

// ErrNoSigningKeys is Verify's error while no Microsoft signing keys are
// loaded: the router cannot tell a real player from a forged one. It still
// matches errIdentity, so callers that refuse on any error keep refusing.
var ErrNoSigningKeys = identityErr(refusalNoKeys, "no Minecraft signing keys loaded")

// jwsHashes are the only JWS algs Verify reads (RFC 7518 §3.1), with their
// hash. none and HS* are absent on purpose: an HMAC "keyed" with a public key
// is the classic alg-confusion forgery.
var jwsHashes = map[string]crypto.Hash{
	"RS256": crypto.SHA256, "RS384": crypto.SHA384, "RS512": crypto.SHA512,
	"PS256": crypto.SHA256, "PS384": crypto.SHA384, "PS512": crypto.SHA512,
	"ES256": crypto.SHA256, "ES384": crypto.SHA384, "ES512": crypto.SHA512,
}

// curveAlg is the one ES alg RFC 7518 §3.4 pairs with an EC key's curve; ""
// for any other curve.
func curveAlg(k *ecdsa.PublicKey) string {
	switch k.Curve {
	case elliptic.P256():
		return "ES256"
	case elliptic.P384():
		return "ES384"
	case elliptic.P521():
		return "ES512"
	}
	return ""
}

// algFits reports whether alg may be verified with pub: the key decides, never
// the header alone. An RSA key takes RS* or PS*, an EC key only its curve's ES*.
func algFits(alg string, pub crypto.PublicKey) bool {
	if _, ok := jwsHashes[alg]; !ok {
		return false
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS")
	case *ecdsa.PublicKey:
		return alg == curveAlg(k)
	}
	return false
}

// verifyJWS checks sig over input as alg with pub; alg must already fit pub.
// ES* signatures are the fixed-size r||s of RFC 7518 §3.4.
func verifyJWS(alg string, pub crypto.PublicKey, input string, sig []byte) bool {
	if !algFits(alg, pub) {
		return false
	}
	h := jwsHashes[alg]
	d := h.New()
	d.Write([]byte(input))
	sum := d.Sum(nil)
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if strings.HasPrefix(alg, "PS") {
			return rsa.VerifyPSS(k, h, sum, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
		return rsa.VerifyPKCS1v15(k, h, sum, sig) == nil
	case *ecdsa.PublicKey:
		size := (k.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return false
		}
		return ecdsa.Verify(k, sum, new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:]))
	}
	return false
}

// IdentityVerifier checks the Minecraft identity a NetherNet offer carries
// (spec §19.14) before the router may wake a server. It never logs a token.
type IdentityVerifier struct {
	jwksURL string
	hc      *http.Client
	now     func() time.Time

	fetchMu   sync.Mutex // one JWKS fetch at a time
	mu        sync.RWMutex
	keys      map[string]crypto.PublicKey // *rsa.PublicKey or *ecdsa.PublicKey
	lastFetch time.Time

	// OnKeys, when set before first use, is called after every JWKS fetch
	// with whether any signing keys are loaded (verify_keys_loaded).
	OnKeys func(loaded bool)
}

func NewIdentityVerifier(jwksURL string, hc *http.Client, now func() time.Time) *IdentityVerifier {
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	if now == nil {
		now = time.Now
	}
	return &IdentityVerifier{jwksURL: jwksURL, hc: hc, now: now, keys: map[string]crypto.PublicKey{}}
}

// Verify reads the offer's a=identity (Mojang NetherNet onboarding guide
// §5.1): the GameServerToken must be a JWT from Microsoft's keys with the
// expected iss, aud and exp, its alg read from the header within RS*, PS* and
// ES* and fitting the key (algFits), and its detached "fingerprints" JWS,
// signed by the token's cpk (P-256, P-384 or P-521) as that curve's ES*, must
// cover exactly this offer's a=fingerprint lines. This proves a real Minecraft
// player, not this exact offer: an assertion lifted whole, with its
// a=fingerprint line, still verifies until
// exp and can cause a wake, but never a join, because DTLS needs the private
// key behind that fingerprint (guide §5.1; R34 caps wakes per XUID in B3).
func (v *IdentityVerifier) Verify(ctx context.Context, offerSDP string) (Identity, error) {
	var identity string
	var fps []sdpFingerprint
	seen := 0
	for _, l := range sdpLines(offerSDP) {
		if val, ok := strings.CutPrefix(l, "a=identity:"); ok {
			identity, seen = strings.TrimSpace(val), seen+1
		} else if val, ok := strings.CutPrefix(l, "a=fingerprint:"); ok {
			f := strings.Fields(val)
			if len(f) != 2 {
				return Identity{}, identityErr(refusalMissing, "malformed a=fingerprint")
			}
			fps = append(fps, sdpFingerprint{Algorithm: f[0], Digest: f[1]})
		}
	}
	if seen != 1 || identity == "" {
		return Identity{}, identityErr(refusalMissing, "offer needs exactly one a=identity")
	}
	if len(fps) == 0 {
		return Identity{}, identityErr(refusalMissing, "offer has no a=fingerprint")
	}

	raw, err := decodeAnyBase64(identity)
	if err != nil {
		return Identity{}, identityErr(refusalMissing, "a=identity is not base64")
	}
	var envelope struct {
		Assertion string `json:"assertion"`
	}
	var assertion struct {
		Token        string `json:"token"`
		Fingerprints string `json:"fingerprints"`
	}
	if json.Unmarshal(raw, &envelope) != nil || json.Unmarshal([]byte(envelope.Assertion), &assertion) != nil ||
		assertion.Token == "" || assertion.Fingerprints == "" {
		return Identity{}, identityErr(refusalMissing, "malformed identity assertion")
	}

	claims, err := v.verifyToken(ctx, assertion.Token)
	if err != nil {
		return Identity{}, err
	}
	cpk, err := parseCPK(claims.CPK)
	if err != nil {
		return Identity{}, err
	}
	if err := verifyFingerprints(assertion.Fingerprints, fps, cpk); err != nil {
		return Identity{}, err
	}
	return Identity{XUID: claims.XID, Gamertag: claims.XName}, nil
}

type tokenClaims struct {
	Iss   string          `json:"iss"`
	Aud   json.RawMessage `json:"aud"`
	Exp   int64           `json:"exp"`
	XID   string          `json:"xid"`
	XName string          `json:"xname"`
	CPK   string          `json:"cpk"`
}

type jwsHeader struct {
	Alg  string   `json:"alg"`
	Kid  string   `json:"kid"`
	Crit []string `json:"crit"`
}

func (v *IdentityVerifier) verifyToken(ctx context.Context, token string) (tokenClaims, error) {
	var claims tokenClaims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, identityErr(refusalMalformed, "token is not a JWS")
	}
	var h jwsHeader
	if decodeJSONSegment(parts[0], &h) != nil {
		return claims, identityErr(refusalMalformed, "token header is malformed")
	}
	if len(h.Crit) > 0 {
		return claims, identityErr(refusalTokenAlg, "token header has crit")
	}
	if _, ok := jwsHashes[h.Alg]; !ok { // refused before any JWKS fetch
		return claims, identityErr(refusalTokenAlg, "token alg is not allowed")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return claims, identityErr(refusalMalformed, "token signature is not base64url")
	}
	key, err := v.key(ctx, h.Kid)
	if err != nil {
		return claims, err
	}
	if !algFits(h.Alg, key) {
		return claims, identityErr(refusalTokenAlg, "token alg does not fit its key")
	}
	if !verifyJWS(h.Alg, key, parts[0]+"."+parts[1], sig) {
		return claims, identityErr(refusalTokenSig, "token signature does not verify")
	}
	if decodeJSONSegment(parts[1], &claims) != nil {
		return claims, identityErr(refusalClaims, "token claims are malformed")
	}
	if claims.Iss != identityIssuer {
		return claims, identityErr(refusalClaims, "token issuer")
	}
	if !audienceHas(claims.Aud, identityAudience) {
		return claims, identityErr(refusalClaims, "token audience")
	}
	if claims.Exp == 0 || v.now().After(time.Unix(claims.Exp, 0).Add(identitySkew)) {
		return claims, identityErr(refusalClaims, "token expired")
	}
	if claims.XID == "" || claims.XName == "" {
		return claims, identityErr(refusalClaims, "token names no player")
	}
	return claims, nil
}

func audienceHas(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	return json.Unmarshal(raw, &many) == nil && slices.Contains(many, want)
}

// parseCPK reads the token's cpk claim: base64 DER (PKIX) of an EC key, as the
// same issuer's login token carries it (gophertunnel login.ParsePublicKey).
// Today's client sends P-384; P-256 and P-521 are taken too, since the guide
// reads the fingerprints' alg from its header (§5.1 step 5).
func parseCPK(cpk string) (*ecdsa.PublicKey, error) {
	der, err := decodeAnyBase64(cpk)
	if err != nil {
		return nil, identityErr(refusalCPK, "cpk is not base64")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, identityErr(refusalCPK, "cpk is not a public key")
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || curveAlg(ec) == "" {
		return nil, identityErr(refusalCPK, "cpk must be a P-256, P-384 or P-521 key")
	}
	return ec, nil
}

type sdpFingerprint struct {
	Algorithm string `json:"algorithm"`
	Digest    string `json:"digest"`
}

// canonicalFingerprints is the detached payload of guide §5.1 step 4: every
// a=fingerprint as {"fingerprint":[{"algorithm":…,"digest":…}]}, keys sorted,
// no whitespace, minimal escaping.
func canonicalFingerprints(fps []sdpFingerprint) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(struct {
		Fingerprint []sdpFingerprint `json:"fingerprint"`
	}{fps}); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func verifyFingerprints(jws string, fps []sdpFingerprint, cpk *ecdsa.PublicKey) error {
	parts := strings.Split(jws, ".")
	if len(parts) != 3 || parts[1] != "" {
		return identityErr(refusalMalformed, "fingerprints must be a detached JWS")
	}
	var h jwsHeader
	if decodeJSONSegment(parts[0], &h) != nil {
		return identityErr(refusalMalformed, "fingerprints header is malformed")
	}
	if len(h.Crit) > 0 || !algFits(h.Alg, cpk) {
		return identityErr(refusalFPAlg, "fingerprints need alg "+curveAlg(cpk)+" and no crit")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return identityErr(refusalMalformed, "fingerprints signature is not base64url")
	}
	payload, err := canonicalFingerprints(fps)
	if err != nil {
		return identityErr(refusalFPSig, "fingerprints payload")
	}
	if !verifyJWS(h.Alg, cpk, parts[0]+"."+base64.RawURLEncoding.EncodeToString(payload), sig) {
		return identityErr(refusalFPSig, "fingerprints do not match this offer")
	}
	return nil
}

// key returns the JWKS key for kid. An unknown kid refetches the JWKS at most
// once per jwksRefetchEvery (every jwksRetryEmpty while no keys are cached); a
// failed fetch keeps the cached keys.
func (v *IdentityVerifier) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	if k := v.cachedKey(kid); k != nil {
		return k, nil
	}
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	if k := v.cachedKey(kid); k != nil { // fetched while we waited
		return k, nil
	}
	v.mu.RLock()
	last, empty := v.lastFetch, len(v.keys) == 0
	v.mu.RUnlock()
	every := jwksRefetchEvery
	if empty {
		every = jwksRetryEmpty
	}
	if last.IsZero() || v.now().Sub(last) >= every {
		if err := v.fetchLocked(ctx); err != nil {
			logrus.WithError(err).Warn("nethernet: JWKS fetch failed; keeping cached keys")
		}
	}
	if k := v.cachedKey(kid); k != nil {
		return k, nil
	}
	v.mu.RLock()
	empty = len(v.keys) == 0
	v.mu.RUnlock()
	if empty {
		return nil, ErrNoSigningKeys
	}
	return nil, identityErr(refusalTokenSig, "token signed by an unknown key")
}

// Refresh fetches the JWKS now, whatever the refetch limit. On failure it keeps
// the cached keys and returns the error. The router calls it once at start
// (non-fatal: Verify still fetches lazily) and every 6 h after that, so a key
// Microsoft removes stops being trusted without waiting for an unknown kid.
// Like every fetch it ignores ctx's cancellation and is bounded by 10 s only.
func (v *IdentityVerifier) Refresh(ctx context.Context) error {
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	return v.fetchLocked(ctx)
}

// fetchLocked runs one JWKS fetch; the caller holds fetchMu. The fetch is
// shared by every player, so it runs detached from the caller's ctx under its
// own timeout: a request that is cancelled or times out never fails it, and so
// never spends the refetch window for everyone else (R35).
func (v *IdentityVerifier) fetchLocked(ctx context.Context) error {
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), jwksFetchTimeout)
	defer cancel()
	keys, err := v.fetchJWKS(fctx)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.lastFetch = v.now() // stamped at the end: callers queued behind a slow fetch do not repeat it (N-1)
	if err == nil {
		v.keys = keys
	}
	if v.OnKeys != nil {
		v.OnKeys(len(v.keys) > 0)
	}
	return err
}

func (v *IdentityVerifier) cachedKey(kid string) crypto.PublicKey {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.keys[kid]
}

func (v *IdentityVerifier) fetchJWKS(ctx context.Context) (map[string]crypto.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS returned %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kty, Use, Kid, N, E, Crv, X, Y string
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("JWKS decode: %w", err)
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		if (k.Use != "" && k.Use != "sig") || k.Kid == "" {
			continue
		}
		switch k.Kty {
		case "RSA": // what Microsoft serves today
			n, errN := base64.RawURLEncoding.DecodeString(k.N)
			e, errE := base64.RawURLEncoding.DecodeString(k.E)
			if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
				continue
			}
			keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		case "EC": // RFC 7518 §6.2; ParseUncompressedPublicKey refuses a point off the curve
			curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}[k.Crv]
			x, errX := base64.RawURLEncoding.DecodeString(k.X)
			y, errY := base64.RawURLEncoding.DecodeString(k.Y)
			if curve == nil || errX != nil || errY != nil {
				continue
			}
			size := (curve.Params().BitSize + 7) / 8
			if len(x) != size || len(y) != size {
				continue
			}
			pub, err := ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
			if err != nil {
				continue
			}
			keys[k.Kid] = pub
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS has no usable signing keys")
	}
	return keys, nil
}

func decodeJSONSegment(seg string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// decodeAnyBase64 accepts standard or URL-safe base64, padded or not: the
// guide says only "base64" for a=identity.
func decodeAnyBase64(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}
