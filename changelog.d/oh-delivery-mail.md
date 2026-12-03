### Testing

- FuzzSetupLinkEmailMIMERoundTrip now compares the subject with a written-out expectation (not subjectFor) and seeds a hostile install name; 7 oracle-health plants (HTML escaping per field, extra recipient, subject leak), all detected.
