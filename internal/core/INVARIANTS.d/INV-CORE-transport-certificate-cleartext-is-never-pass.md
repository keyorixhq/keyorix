- **INV-CORE-transport-certificate-cleartext-is-never-pass** The `transport-certificate`
  control (ADR-126 2.12, #5080) is never Pass while the server reports a listener serving
  cleartext on the network, whatever certificate another listener serves. During the upgrade
  grace period (the observation names the release that ends it) it is a Gap whose detail begins
  `DEVIATION` and names that release; without a grace period it is a plain Gap with no grace
  wording. A process with no observer, a proxy source, an acme source with no certificate and a
  certificate that could not be read are Unknown, never Pass. The control is its own control and
  is not folded into `certificate-hygiene` (the #397 false-pass class). The clock is the
  posture's `GeneratedAt`; nothing here reads `time.Now`. The observation is not serialised
  (`json:"-"`), so the posture's wire shape is unchanged.
  Guard: `transport_certificate_test.go` `TestTransportCertificateControl_CleartextGrace`,
  `TestTransportCertificateControl_EachMode`, `TestTransportCertificateControl_ExpiryBoundaries`,
  `TestCompliancePosture_TransportCertificateNotSerialised`. **Not covered**: that the server's
  observer reports cleartext listeners correctly (`server/wire_transport_certificate_test.go`
  `TestObserveTransportCertificate_CleartextGraceBoundary` covers that side).
