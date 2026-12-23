package coretests

// projDesc returns a pointer to s for the *string description argument of
// UpdateProject / UpdateProjectFields (#5892).
func projDesc(s string) *string { return &s }
