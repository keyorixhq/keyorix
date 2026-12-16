### Security
- **SIEM forwarder no longer drops the spooled backlog on a bare 2xx.** `send()` now reads the answer to its end (bounded; a read error, reset or truncated body is a retryable failure) and accepts only the provider's documented success answer: Splunk HEC HTTP 200 with JSON `code` 0, Datadog Logs intake 200/202 with an empty JSON object, generic webhook any complete 2xx. A proxy or captive portal answering 200 no longer drains the off-box backlog (issue 5598). An acknowledgement proves the endpoint answered in the provider's shape, not that the event was indexed.

### Testing
- **Hostile-endpoint fuzz target for the SIEM forwarder's spool replay.** `FuzzSIEMForwarderHostileEndpoint` serves the forwarder mutated answers (wrong body, redirect, truncated or reset answer, gzip bomb, faults) and checks that a spooled event leaves the spool only after an acknowledged answer, per provider.
