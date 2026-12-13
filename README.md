# mtc-integration

Integration code for using a Crypto4A QxHSM as the signing HSM of a
[Merkle Tree Certificate](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/) (MTC) CA.

This repository is a working area shared with external collaborators. Expect breaking changes; nothing
here is a stable API yet.

## Layout

```
.
├── api/v5.0.1/proto/   QxHSM gRPC API from firmware 5.0.1, copied as-is
└── go/                 Go module
    ├── cmd/mtc/        CLI for trying the library against a QxHSM
    ├── pkg/crypto4a/   crypto.Signer backed by a QxHSM key
    └── pkg/pb/         Go and Connect bindings generated from api/
```

## Go library

`pkg/crypto4a` exposes a key held in the QxHSM as a standard `crypto.Signer`, over the Keyman gRPC API
([connect-go](https://connectrpc.com)). It supports ML-DSA (pure, or HashML-DSA with SHA-512), ECDSA
(P-256, P-384, P-521) and Ed25519 keys. `Public()` returns the standard library key type.

```go
import "github.com/Crypto4A-Labs/mtc-integration/go/pkg/crypto4a"

conn, err := crypto4a.Connect(ctx, crypto4a.Config{URL: "https://qxhsm.example:8443"})
if err != nil {
	return err
}
signer, err := conn.Signer(ctx, keyID) // keyID is the key's UUID in the HSM
if err != nil {
	return err
}
sig, err := signer.Sign(nil, message, crypto.Hash(0)) // pure ML-DSA or Ed25519
```

`Connect` uses `Config.HTTPClient` and checks the endpoint with a `Recite` RPC.
If the application already has a generated Keyman client, pass it to
`crypto4a.NewConn(keyman, signTimeout)` to use the same client for management and signing.
The [QxNode example](go/pkg/crypto4a/example_test.go) sends `X-API-KEY` and the optional
`X-C4A-HOST-ID` as gRPC metadata over HTTPS. For an `http://` endpoint, gRPC needs a
transport that allows unencrypted HTTP/2.

The context passed to `conn.Signer` covers key lookup. Each signing call gets a fresh
deadline. `Connect` takes the signing timeout from its HTTP client and `NewConn` accepts
it directly. Both default to 30 seconds for a nonpositive timeout.

For pure ML-DSA, when the encoded request reaches Keyman's 2 MiB unary limit,
the signer computes the 64-byte message representative (external μ) locally and
sends it to `sign_digest` with the same ML-DSA mechanism. This lets
`x509.CreateRevocationList` sign large CRLs with pure ML-DSA.

## CLI

- `mtc roundtrip --url ... --generation-type ML-DSA-44`: generates a key pair, signs, verifies with the
  public key, then deletes both keys.
- `mtc recite --url ...`: lists the HSM's key pair generation types and signing mechanisms.

## Building

Building and testing require Go 1.27.3 or later. To regenerate the bindings, Go
downloads the pinned plugins and the [Buf compiler](https://buf.build/docs/generate/).

```sh
cd go
go generate ./...   # regenerate pkg/pb from api/
go vet ./...
go test ./...
go build -o bin/mtc ./cmd/mtc
```

Then, from the repository root, `. ./setenv.sh` in bash or zsh puts `go/bin` on your `PATH` and loads
tab completion for `mtc`. In zsh, `compinit` must have run first, as it does in most setups.

## API

The `.proto` files are copied unchanged from the firmware, one directory per firmware version.
`keyman_service.proto` (service `Keyman`) holds the key management and signing calls. The files have no
`go_package` option, so the generator in `go/pkg/pb` supplies the Go import paths.
The generated headers show `protoc (unknown)` because Buf compiles the schemas itself.

## License

MIT, see [LICENSE](LICENSE).
