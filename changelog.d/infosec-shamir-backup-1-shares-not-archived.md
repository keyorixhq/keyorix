### Security

- `admin backup` no longer archives the Shamir provider's share files (`shamir_share_files`), so a stolen archive alone can no longer rebuild the KEK. `admin restore` uses the shares already on the target and, when a configured share file is missing or empty, refuses before changing anything with a message naming the missing files. Archives taken before this change still restore (their share entries are skipped), but they contain the shares and must be treated as key material (docs/upgrading.d/shamir-shares-not-in-backups.md).
