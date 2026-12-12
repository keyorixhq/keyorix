- **INV-ADMIN-otp-delivered-before-stored** `keyorix-server admin recover-admin` and `admin
  reset-mfa` write the one-time password they generate to the output, every write checked,
  BEFORE its hash is stored (`server/admin/otp_delivery.go`, `performRecoverAdminDelivering`,
  `performResetMFADelivering`). A failed write stores nothing: the account keeps its password,
  state, second factors and sessions, and no `admin.recover_admin` / `admin.reset_mfa` row is
  written. An output that discards what is written (the null device, which a closed stdout
  becomes) is refused before the recovery key is read. A store that fails after the password was
  shown says the password on the screen was not set. Why: both commands stored the hash and then
  printed the password unchecked, so a closed stdout or a pipe whose reader had gone left the
  account locked behind a password nobody saw until the next recovery. Guard:
  `admin_otp_delivery_test.go` (`TestRecoverAdmin_OTPOutputLost_StoresNothing`,
  `TestResetMFA_OTPOutputLost_StoresNothing`, `TestOTPCommands_DeliveredPasswordIsTheStoredOne`).
  Not covered: a pipe reader that accepts the bytes and then discards them, or a `kill -9`
  between the write and the store (the shown password then never works; run the command again).
