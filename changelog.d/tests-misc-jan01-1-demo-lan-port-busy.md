### Fixed
- **`deploy/demo-lan/install.sh` port check.** `port_busy` piped `ss` into `grep -q` under `pipefail`; with several listeners on the port (IPv4 and IPv6) the early-exiting `grep -q` could make an upstream stage die of SIGPIPE and report the port as free. It now reads all of `ss`'s output before testing it (shellcheck 0.12 SC2337).
