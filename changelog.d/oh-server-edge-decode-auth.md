### Testing

- FuzzHTTPXDecodeEdge now compares the decode verdict with encoding/json and asserts 413 over the cap; FuzzGRPCEdgeAuthMetadata asserts a handler is reached only with a minted bearer token and that minted tokens are accepted; nine oracle-health plants all DETECTED.
