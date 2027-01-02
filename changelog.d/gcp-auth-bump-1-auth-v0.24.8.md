### Internal
- **Google auth library bumped to v0.24.8 (`google.golang.org/api` v0.319.0).** The library's own OAuth token client refuses redirects from v0.24.6, the release #6431 held back; pinned by `TestGCPAuthLibrary_TokenFetchRefusesRedirects`.
