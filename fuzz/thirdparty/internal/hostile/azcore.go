package hostile

// KnownAzcoreNestedErrorBody reports whether a response is the shape that triggers the
// unfixed azcore amplification Azure/azure-sdk-for-go#28052: a response whose status azcore
// does not accept as success (anything but 200, so 3xx and non-200 2xx as well as 4xx/5xx; the
// SDK builds a ResponseError for all of them) and whose JSON body starts with a long run of opening brackets, which runtime.NewResponseError
// pretty-prints eagerly (json.Indent, quadratic in nesting depth).
//
// Registry record: KFZ-2026-055 (upstream fix Azure/azure-sdk-for-go#28096, merged, not yet in a release).
// Remove this function and its call sites once an azcore release that carries the fix is pinned
// (the registry's `exemptions` field for KFZ-2026-055 lists them).
//
// Harnesses that drive azcore skip only the resguard budget for such a response (every other
// oracle still runs); the pinned test in fuzz/thirdparty/azure asserts the amplification
// still exists, and fails once azcore is fixed, which is the cue to delete this exemption.
func KnownAzcoreNestedErrorBody(status int, body []byte) bool {
	if status == 200 {
		return false
	}
	depth := 0
	for _, b := range body {
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		case '[', '{':
			depth++
			if depth >= 1000 {
				return true
			}
		default:
			return false
		}
	}
	return false
}
