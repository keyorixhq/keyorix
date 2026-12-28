### Testing
- **Faster SDK differential fuzzing.** `FuzzSequence` worlds hash passwords at the minimum bcrypt cost, about 3.3 times more inputs in the same time. Test files only; `TestBcryptCostIsTestOnly` pins the production cost.
- `FuzzAuditStateDiff` knows that a passkey re-authentication also records `auth.session_second_factor_confirmed` when it stamps the session.
