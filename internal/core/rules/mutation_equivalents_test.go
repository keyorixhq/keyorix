package rules

// Mutants that gremlins still reports on internal/core/rules after MUTANT-FLOORS-DEC-1
// (`GOMAXPROCS=2 gremlins unleash --workers 1 ./internal/core/rules`), and why no test
// can kill them. A mutant that shows up and is NOT listed here is a new survivor.
//
// EQUIVALENT (the mutated program behaves identically for every input):
//
//   - secret_value_policy.go:44:17  `MinLength > 0` -> `>=`. With MinLength == 0 the
//     second operand `len(value) < 0` is never true.
//   - password_policy.go:172:50  `at > 0` -> `>=` in containsPersonalInfo. With the
//     address starting at '@' the candidate is the empty local part, which the
//     `len(c) >= 3` check below skips.
