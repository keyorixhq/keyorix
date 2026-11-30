package hostile

// KnownAzcoreNestedErrorBody reports whether a response is the shape that triggers the
// unfixed azcore amplification Azure/azure-sdk-for-go#28052: an error status (>= 400) whose
// JSON body starts with a long run of opening brackets, which runtime.NewResponseError
// pretty-prints eagerly (json.Indent, quadratic in nesting depth).
//
// Harnesses that drive azcore skip only the resguard budget for such a response (every other
// oracle still runs); the pinned test in fuzz/thirdparty/azure asserts the amplification
// still exists, and fails once azcore is fixed, which is the cue to delete this exemption.
func KnownAzcoreNestedErrorBody(status int, body []byte) bool {
	if status < 400 {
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
