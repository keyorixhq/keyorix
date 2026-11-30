### Testing

- Azure fuzz harness gains seeds and a pinned test for azcore's nested-JSON error-body amplification (Azure/azure-sdk-for-go#28052: a 40 KB body allocates ~600 MB in `NewResponseError`). The test fails when azcore is fixed, as the signal to turn it into a no-amplification assertion.
