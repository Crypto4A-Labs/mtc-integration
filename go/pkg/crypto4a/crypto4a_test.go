package crypto4a

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"

	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/cryptopb"
	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/keymanpb"
	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/keymanpb/keymanpbconnect"
)

var (
	keyID       = KeyID{1, 2, 3}
	publicKeyID = KeyID{4, 5, 6}
)

// fakeKeyman serves a software key pair and records the last signing mechanism.
type fakeKeyman struct {
	keymanpbconnect.UnimplementedKeymanHandler
	key          crypto.Signer
	lastMech     string
	signResponse *keymanpb.ResponseSign
}

func (f *fakeKeyman) Recite(context.Context, *connect.Request[keymanpb.RequestRecite]) (*connect.Response[keymanpb.ResponseRecite], error) {
	return connect.NewResponse(&keymanpb.ResponseRecite{}), nil
}

func (f *fakeKeyman) GetKeyInfo(_ context.Context, req *connect.Request[keymanpb.RequestKeyInfo]) (*connect.Response[keymanpb.ResponseKeyInfo], error) {
	id := req.Msg.GetKeyUuid()
	var class cryptopb.KeyClass
	switch {
	case bytes.Equal(id, keyID[:]):
		class = cryptopb.KeyClass_KEY_CLASS_PRIVATE_KEY
	case bytes.Equal(id, publicKeyID[:]):
		class = cryptopb.KeyClass_KEY_CLASS_PUBLIC_KEY
	default:
		return nil, connect.NewError(connect.CodeNotFound, nil)
	}
	pub, err := toProto(f.key.Public())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&keymanpb.ResponseKeyInfo{KeyInfo: &cryptopb.KeyInfo{
		KeyUuid:   id,
		KeyClass:  class,
		PublicKey: pub,
	}}), nil
}

func (f *fakeKeyman) Sign(_ context.Context, req *connect.Request[keymanpb.RequestSign]) (*connect.Response[keymanpb.ResponseSign], error) {
	return f.sign(req.Msg, false)
}

func (f *fakeKeyman) SignDigest(_ context.Context, req *connect.Request[keymanpb.RequestSign]) (*connect.Response[keymanpb.ResponseSign], error) {
	return f.sign(req.Msg, true)
}

func (f *fakeKeyman) sign(req *keymanpb.RequestSign, digest bool) (*connect.Response[keymanpb.ResponseSign], error) {
	if f.signResponse != nil {
		return connect.NewResponse(f.signResponse), nil
	}
	mech := req.GetParameters().GetMechanism()
	f.lastMech = mech.GetSimple().GetType() + mech.GetWithContext().GetType()
	if digest {
		f.lastMech = "digest:" + f.lastMech
	}
	var sig []byte
	var err error
	switch k := f.key.(type) {
	case *mldsa.PrivateKey:
		switch {
		case digest && mech.GetWithContext().GetType() == k.PublicKey().Parameters().String():
			sig, err = k.Sign(nil, req.GetData(), crypto.MLDSAMu)
		case digest:
			sig = []byte("HashML-DSA") // not implemented by crypto/mldsa
		default:
			sig, err = k.Sign(nil, req.GetData(), &mldsa.Options{Context: string(mech.GetWithContext().GetContext())})
		}
	case *ecdsa.PrivateKey:
		sig, err = ecdsa.SignASN1(rand.Reader, k, req.GetData())
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, req.GetData())
	}
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&keymanpb.ResponseSign{Signature: &cryptopb.Signature{Value: sig}}), nil
}

func toProto(pub crypto.PublicKey) (*cryptopb.PublicKey, error) {
	switch pub := pub.(type) {
	case *mldsa.PublicKey:
		return &cryptopb.PublicKey{Type: &cryptopb.PublicKey_MlDsa{MlDsa: &cryptopb.PublicKeyMLDSA{
			ParameterSet: pub.Parameters().String(), Value: pub.Bytes(),
		}}}, nil
	case *ecdsa.PublicKey:
		point, err := pub.Bytes()
		if err != nil {
			return nil, err
		}
		oid, _ := asn1.Marshal(oidP256)
		size := (len(point) - 1) / 2
		return &cryptopb.PublicKey{Type: &cryptopb.PublicKey_Ec{Ec: &cryptopb.PublicKeyEC{
			CurveOid: oid,
			// The HSM sends Java BigInteger bytes: a leading zero sign byte
			// on x, and leading zeroes stripped on y.
			Point: &cryptopb.EcPoint{X: append([]byte{0}, point[1:1+size]...), Y: bytes.TrimLeft(point[1+size:], "\x00")},
		}}}, nil
	case ed25519.PublicKey:
		oid, _ := asn1.Marshal(oidEd25519)
		return &cryptopb.PublicKey{Type: &cryptopb.PublicKey_Edwards{Edwards: &cryptopb.PublicKeyEdwards{
			CurveOid: oid, PublicKey: pub,
		}}}, nil
	}
	return nil, fmt.Errorf("unsupported key %T", pub)
}

func testConfig(t *testing.T, fake *fakeKeyman) Config {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(keymanpbconnect.NewKeymanHandler(fake))
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return Config{URL: srv.URL, HTTPClient: srv.Client()}
}

func testConn(t *testing.T, fake *fakeKeyman) *Conn {
	t.Helper()
	conn, err := Connect(t.Context(), testConfig(t, fake))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func testSigner(t *testing.T, key crypto.Signer) (crypto.Signer, *fakeKeyman) {
	fake := &fakeKeyman{key: key}
	conn := testConn(t, fake)
	s, err := conn.Signer(t.Context(), keyID)
	if err != nil {
		t.Fatal(err)
	}
	if !key.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(s.Public()) {
		t.Fatal("Public does not match the HSM key")
	}
	return s, fake
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestSigner(t *testing.T) {
	msg := []byte("tree head")
	sha256Digest := sha256.Sum256(msg)
	sha512Digest := sha512.Sum512(msg)
	mlKey := must(mldsa.GenerateKey(mldsa.MLDSA44()))
	ecKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	edKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))

	tests := []struct {
		name     string
		key      crypto.Signer
		message  []byte
		opts     crypto.SignerOpts
		wantMech string
		verify   func(sig []byte) bool
	}{
		{"ML-DSA", mlKey, msg, nil, "ML-DSA-44", func(sig []byte) bool {
			return mldsa.Verify(mlKey.PublicKey(), msg, sig, nil) == nil
		}},
		{"ML-DSA context", mlKey, msg, &mldsa.Options{Context: "ctx"}, "ML-DSA-44", func(sig []byte) bool {
			return mldsa.Verify(mlKey.PublicKey(), msg, sig, &mldsa.Options{Context: "ctx"}) == nil
		}},
		{"HashML-DSA", mlKey, sha512Digest[:], crypto.SHA512, "digest:ML-DSA-44-WITH-SHA512", nil},
		{"ECDSA", ecKey, sha256Digest[:], crypto.SHA256, "digest:ECDSA_SHA256", func(sig []byte) bool {
			return ecdsa.VerifyASN1(&ecKey.PublicKey, sha256Digest[:], sig)
		}},
		{"Ed25519", edKey, msg, crypto.Hash(0), "EdDSA_Ed25519", func(sig []byte) bool {
			return ed25519.Verify(edKey.Public().(ed25519.PublicKey), msg, sig)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, fake := testSigner(t, tt.key)
			sig, err := s.Sign(nil, tt.message, tt.opts)
			if err != nil {
				t.Fatal(err)
			}
			if fake.lastMech != tt.wantMech {
				t.Errorf("mechanism %q, want %q", fake.lastMech, tt.wantMech)
			}
			if tt.verify != nil && !tt.verify(sig) {
				t.Error("signature does not verify")
			}
		})
	}
}

func TestSignerRejects(t *testing.T) {
	msg := []byte("tree head")
	tests := []struct {
		name    string
		key     crypto.Signer
		message []byte
		opts    crypto.SignerOpts
	}{
		{"ML-DSA mu", must(mldsa.GenerateKey(mldsa.MLDSA44())), make([]byte, 64), crypto.MLDSAMu},
		{"ECDSA message", must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), msg, crypto.Hash(0)},
		{"ECDSA short digest", must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), msg, crypto.SHA256},
		{"HashML-DSA SHA-256", must(mldsa.GenerateKey(mldsa.MLDSA44())), make([]byte, 32), crypto.SHA256},
		{"Ed25519ph", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), make([]byte, 64), crypto.SHA512},
		{"Ed25519ctx", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), msg, &ed25519.Options{Context: "ctx"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := testSigner(t, tt.key)
			if _, err := s.Sign(nil, tt.message, tt.opts); err == nil {
				t.Error("Sign succeeded")
			}
		})
	}
}

func TestSignerRejectsEmptySignature(t *testing.T) {
	key := must(mldsa.GenerateKey(mldsa.MLDSA44()))
	for _, tt := range []struct {
		name     string
		response *keymanpb.ResponseSign
		data     []byte
		hash     crypto.Hash
	}{
		{"Sign omits signature", &keymanpb.ResponseSign{}, []byte("tree head"), 0},
		{"SignDigest omits value", &keymanpb.ResponseSign{Signature: &cryptopb.Signature{}}, make([]byte, sha512.Size), crypto.SHA512},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn := testConn(t, &fakeKeyman{key: key, signResponse: tt.response})
			signer, err := conn.Signer(t.Context(), keyID)
			if err != nil {
				t.Fatal(err)
			}
			if sig, err := signer.Sign(nil, tt.data, tt.hash); sig != nil || err == nil {
				t.Errorf("Sign returned (%x, %v), want nil and an error", sig, err)
			}
		})
	}
}

func TestSignerUnknownKey(t *testing.T) {
	conn := testConn(t, &fakeKeyman{key: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))})
	if _, err := conn.Signer(t.Context(), KeyID{9}); err == nil {
		t.Error("Signer succeeded for an unknown key")
	}
}

func TestPublicKey(t *testing.T) {
	key := must(mldsa.GenerateKey(mldsa.MLDSA44()))
	conn := testConn(t, &fakeKeyman{key: key})
	for _, id := range []KeyID{publicKeyID, keyID} {
		pub, err := conn.PublicKey(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if !key.PublicKey().Equal(pub) {
			t.Errorf("PublicKey(%s) does not match the generated key", id)
		}
	}
	if _, err := conn.Signer(t.Context(), publicKeyID); err == nil {
		t.Error("Signer accepted a public key object")
	}
}

type stalledSignClient struct {
	keymanpbconnect.KeymanClient
}

func (stalledSignClient) Sign(ctx context.Context, _ *connect.Request[keymanpb.RequestSign]) (*connect.Response[keymanpb.ResponseSign], error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestSignerDeadlines(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	for _, tt := range []struct {
		name    string
		timeout time.Duration
		want    time.Duration
	}{
		{"default", 0, 30 * time.Second},
		{"configured", time.Minute, time.Minute},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := testConfig(t, &fakeKeyman{key: key})
			config.HTTPClient.Timeout = tt.timeout
			conn, err := Connect(t.Context(), config)
			if err != nil {
				t.Fatal(err)
			}
			conn.keyman = stalledSignClient{conn.keyman}
			lookupCtx, cancel := context.WithCancel(t.Context())
			signer, err := conn.Signer(lookupCtx, keyID)
			cancel()
			if err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				// The second call must get a full timeout after the first expires.
				for range 2 {
					start := time.Now()
					_, err := signer.Sign(nil, []byte("tree head"), crypto.Hash(0))
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("Sign returned %v, want deadline exceeded", err)
					}
					if elapsed := time.Since(start); elapsed != tt.want {
						t.Fatalf("Sign timed out after %v, want %v", elapsed, tt.want)
					}
				}
			})
		})
	}
}

func TestConnectUnreachable(t *testing.T) {
	if _, err := Connect(t.Context(), Config{URL: "http://127.0.0.1:1"}); err == nil {
		t.Error("Connect succeeded to a closed port")
	}
}

func TestNewConnUsesExistingClient(t *testing.T) {
	key := must(mldsa.GenerateKey(mldsa.MLDSA44()))
	cfg := testConfig(t, &fakeKeyman{key: key})
	var calls []string
	record := connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			calls = append(calls, req.Spec().Procedure)
			return next(ctx, req)
		}
	})
	client := keymanpbconnect.NewKeymanClient(cfg.HTTPClient, cfg.URL, connect.WithGRPC(), connect.WithInterceptors(record))
	conn := NewConn(client, 0)
	signer := must(conn.Signer(t.Context(), keyID))
	if _, err := signer.Sign(nil, []byte("test message"), crypto.Hash(0)); err != nil {
		t.Fatal(err)
	}
	want := []string{keymanpbconnect.KeymanGetKeyInfoProcedure, keymanpbconnect.KeymanSignProcedure}
	if !slices.Equal(calls, want) {
		t.Errorf("Keyman RPCs = %v, want %v", calls, want)
	}
}

func TestKeyIDString(t *testing.T) {
	id := KeyID{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	if got, want := id.String(), "12345678-9abc-def0-0123-456789abcdef"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}
