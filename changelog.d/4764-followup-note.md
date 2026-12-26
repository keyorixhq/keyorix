### Fixed

- Copying a secret whose source is suspended, has used all its reads or is outside its access schedule now answers that refusal's status and stable code (409/409/403) instead of a 500. The "environment not found" refusal of a copy names the environment instead of echoing the storage error.
