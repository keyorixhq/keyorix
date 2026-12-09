### Internal
- **Removed the unused exported `KeyorixCore.RequireMachinePrivilegeCeiling`.** It only wrapped the machine privilege ceiling (MACH-001) that `IssueMachineToken` runs, and had no caller outside tests since the RemoteStorage proxy tree was deleted. Its tests now call the ceiling itself, so their coverage is unchanged.
