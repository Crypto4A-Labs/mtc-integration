// Package crypto4a exposes keys held in a Crypto4A QxHSM as [crypto.Signer]
// values, using the QxHSM Keyman gRPC API.
package crypto4a

import (
	"context"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"connectrpc.com/connect"

	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/cryptopb"
	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/keymanpb"
	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/keymanpb/keymanpbconnect"
)

// Config configures a connection to a QxHSM.
type Config struct {
	// URL is the base URL of the Keyman gRPC endpoint, such as
	// "https://qxhsm.example:8443".
	URL string

	// HTTPClient sends the gRPC requests. gRPC requires HTTP/2: for an
	// "http" URL, the client's transport must allow unencrypted HTTP/2.
	// Keyman returns error stack traces in response headers, so a header
	// limit of at least 32 MiB is recommended. If nil, [http.DefaultClient]
	// is used, which only negotiates HTTP/2 over TLS. Each signing RPC uses
	// the client's Timeout, or 30 seconds if the client has no timeout.
	HTTPClient *http.Client
}

// Conn is a connection to a QxHSM. It is safe for concurrent use.
type Conn struct {
	keyman      keymanpbconnect.KeymanClient
	signTimeout time.Duration
}

// NewConn wraps an existing Keyman client. The first RPC is made when the
// caller looks up a key. Each signing RPC gets its own signTimeout, which
// defaults to 30 seconds if zero or negative.
func NewConn(client keymanpbconnect.KeymanClient, signTimeout time.Duration) *Conn {
	if signTimeout <= 0 {
		signTimeout = 30 * time.Second
	}
	return &Conn{keyman: client, signTimeout: signTimeout}
}

// Connect connects to the QxHSM described by config, and checks that it
// responds.
func Connect(ctx context.Context, config Config) (*Conn, error) {
	if config.URL == "" {
		return nil, errors.New("crypto4a: missing URL")
	}
	httpClient := config.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	client := keymanpbconnect.NewKeymanClient(httpClient, config.URL, connect.WithGRPC())
	if _, err := client.Recite(ctx, connect.NewRequest(&keymanpb.RequestRecite{})); err != nil {
		return nil, fmt.Errorf("crypto4a: connecting to %s: %w", config.URL, err)
	}
	return NewConn(client, httpClient.Timeout), nil
}

// KeyID is the UUID of a key object in the QxHSM.
type KeyID [16]byte

// String returns the key ID in the canonical UUID form.
func (id KeyID) String() string {
	h := hex.EncodeToString(id[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// Signer returns a [crypto.Signer] for the private key identified by key.
// ML-DSA, ECDSA and Ed25519 keys are supported. Public returns a
// [*mldsa.PublicKey], [*ecdsa.PublicKey] or [ed25519.PublicKey] respectively.
//
// ctx applies to the key lookup. Each subsequent Sign call starts its own timeout.
func (c *Conn) Signer(ctx context.Context, key KeyID) (crypto.Signer, error) {
	pub, err := c.lookupPublicKey(ctx, key, true)
	if err != nil {
		return nil, err
	}
	return &signer{conn: c, key: key, pub: pub}, nil
}

// PublicKey returns the public key for either the public or private key object
// of an ML-DSA, ECDSA or Ed25519 key pair.
func (c *Conn) PublicKey(ctx context.Context, key KeyID) (crypto.PublicKey, error) {
	return c.lookupPublicKey(ctx, key, false)
}

func (c *Conn) lookupPublicKey(ctx context.Context, key KeyID, privateOnly bool) (crypto.PublicKey, error) {
	resp, err := c.keyman.GetKeyInfo(ctx, connect.NewRequest(&keymanpb.RequestKeyInfo{KeyUuid: key[:]}))
	if err != nil {
		return nil, fmt.Errorf("crypto4a: getting key %s: %w", key, err)
	}
	info := resp.Msg.GetKeyInfo()
	class := info.GetKeyClass()
	if privateOnly && class != cryptopb.KeyClass_KEY_CLASS_PRIVATE_KEY {
		return nil, fmt.Errorf("crypto4a: key %s is a %v, not a private key", key, class)
	}
	if class != cryptopb.KeyClass_KEY_CLASS_PRIVATE_KEY && class != cryptopb.KeyClass_KEY_CLASS_PUBLIC_KEY {
		return nil, fmt.Errorf("crypto4a: key %s is a %v and has no public key", key, class)
	}
	pub, err := publicKey(info.GetPublicKey())
	if err != nil {
		return nil, fmt.Errorf("crypto4a: key %s: %w", key, err)
	}
	return pub, nil
}
