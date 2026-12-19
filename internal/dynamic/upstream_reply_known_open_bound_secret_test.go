package dynamic

// Survey on main (ORACLE-FAILOPEN-2): the bound Secret was created (2xx) but
// its reply could not be read, and Issue returned without deleting it.
func init() {
	for _, m := range []string{
		"$ empty", "$ null", "$ wrong-type",
		"$.metadata delete", "$.metadata empty", "$.metadata null", "$.metadata wrong-type",
		"$.metadata.uid delete", "$.metadata.uid empty", "$.metadata.uid null", "$.metadata.uid wrong-type",
		"body empty", "body error-under-200", "body truncated",
	} {
		registerK8sReplyKnownOpen("k8s.Issue/bound-secret", m, "ORACLE-FAILOPEN-2 survey")
	}
}
