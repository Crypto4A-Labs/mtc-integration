package crypto4a_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"connectrpc.com/connect"

	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/crypto4a"
	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/keymanpb"
	"github.com/Crypto4A-Labs/mtc-integration/go/pkg/pb/keymanpb/keymanpbconnect"
)

type qxNodeTransport struct {
	base   http.RoundTripper
	apiKey string
	hostID string
}

func (t qxNodeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("X-API-KEY", t.apiKey)
	if t.hostID != "" {
		req.Header.Set("X-C4A-HOST-ID", t.hostID)
	}
	return t.base.RoundTrip(req)
}

// A ceremony can share one authenticated Keyman client for management and signing.
func ExampleNewConn_qxNode() {
	const endpoint = "https://qxnode.example:8146"
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxResponseHeaderBytes = 32 << 20
	// For a private CA, set transport.TLSClientConfig to a tls.Config with
	// the CA in RootCAs.
	client := &http.Client{
		Transport: qxNodeTransport{transport, os.Getenv("QXHSM_API_KEY"), os.Getenv("QXHSM_HOST_ID")},
		Timeout:   30 * time.Second,
		// Keep the QxNode credentials on the configured endpoint.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	keyman := keymanpbconnect.NewKeymanClient(client, endpoint, connect.WithGRPC())
	conn := crypto4a.NewConn(keyman, client.Timeout)

	ctx := context.Background()
	id := crypto4a.KeyID{1, 2, 3} // Use the private key UUID recorded at generation.
	info, err := keyman.GetObjectInfo(ctx, connect.NewRequest(&keymanpb.RequestObjectInfo{ObjectUuid: id[:]}))
	if err != nil {
		log.Fatal(err)
	}
	signer, err := conn.Signer(ctx, id)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Key %s has public key type %T and properties %v\n", id, signer.Public(), info.Msg.GetObjectInfo().GetProperties())
}
