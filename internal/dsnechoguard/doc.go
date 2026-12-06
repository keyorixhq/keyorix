// Package dsnechoguard holds a repo-wide static guard (test-only): the error a
// database driver returns for a connection string it cannot parse must not be
// wrapped into a returned error or a log call. See
// dsn_parse_error_echo_guard_test.go for what it does and does not recognise.
package dsnechoguard
