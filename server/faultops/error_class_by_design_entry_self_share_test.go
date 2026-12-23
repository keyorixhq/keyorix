package faultops

// The self-share route acts only on the caller's own share, so a user with no
// role is not refused: the absent share answers 404.
func init() {
	registerErrorClassByDesign("REST DELETE /api/v1/secrets/{id}/self-share", "mode:no-privilege",
		"self-scoped route: the caller's own share needs no role")
}
