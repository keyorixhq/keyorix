### Fixed
- **CI: the `server/admin` tests now run in five shards instead of four.** The four shards took 1010-1948 s of their 1800 s limit, so merge-queue runs of unrelated changes failed with `panic: test timed out`. A fifth leg (`admin-5`) brings each shard to about 1120 s. The coverage merge step now also includes the `admin-4` profile, which it had left out.
