package admin

// wireSSOAdminLocalLoginNotice only logs; `admin validate --posture` reports
// the same SSO-linked administrators (collectSSOAdminLocalLoginPosture).
func init() { registerCoreWiring("wireSSOAdminLocalLoginNotice") }
