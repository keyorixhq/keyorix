### Changed

- **The authzdiff resguard tests now share one calibration, so `go test -short ./server/authzdiff/` finishes well inside the quick tier's 8-minute limit.** `TestResguardAuthzCalibrate` and `TestResguardAuthzRedGreen` each ran the full operation × principal calibration sweep (about 80 s each); the sweep now runs once per test binary and both tests use its budget. The measurement, the budget and both assertions (benign case passes, amplified case trips `alloc_bytes`) are unchanged. Test code only.
