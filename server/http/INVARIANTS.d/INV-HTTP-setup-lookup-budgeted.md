- **INV-HTTP-setup-lookup-budgeted** `POST /auth/setup/describe`, the setup-link lookup
  (ADR-028), sits behind `customMiddleware.FailureBudget` per client address: a failed
  lookup (410 dead token, 400 malformed body) spends one unit, a live token costs
  nothing, and after 20 failures the route answers 429 without reaching the lookup,
  then admits one more failure every 3 s. Why: F14 (INFOSEC-WEB-SSO-PAGES-2): describe
  writes nothing and had no budget, so it was an unthrottled token-lookup oracle;
  `POST /auth/setup/consume` is on the login budget. Guard: `setup_sso_pages_test.go`
  (`TestSetupDescribe_FailedLookupsThrottledPerAddress`,
  `TestSetupDescribe_LiveTokenNeverSpendsTheBudget`, through the real router). Not
  covered: the budget is in memory and per replica.
