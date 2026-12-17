### Changed
- **New fuzz targets for the licence file path.** `FuzzLicenseInstallPath` (`keyorix license install` over hostile source/destination files) and `FuzzLicenseGateFile` (the server's licence-file read and `NewGate` fail-closed behaviour) are registered with the fuzz rig. Test-only; no behaviour change.
