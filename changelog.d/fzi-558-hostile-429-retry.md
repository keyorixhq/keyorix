### Testing

- The hostile-server fuzz targets of `audit export`, `compliance` force downloads and `machine-token` now model the CLI's 429 wait-and-retry (CLI-RETRY-429-1): a 429 that the transport answers by sending the same request again is no longer reported as a stuck cursor, an incomplete page, a retry storm or a hang. No product code changes.
