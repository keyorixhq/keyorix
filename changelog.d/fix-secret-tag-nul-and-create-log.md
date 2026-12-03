### Fixed

- A secret tag that contains a NUL or other control character, or invalid UTF-8, is now refused with a validation error when a secret is created or its tags are set. Before, PostgreSQL rejected such a tag at the tag write, the create still answered 201 with the secret left untagged, and the server log line for that failure carried the secret name and the driver text, which quotes the tag. A rejected tag is no longer quoted back in the validation error (it names its position), and that log line now names the secret by id and the PostgreSQL SQLSTATE only (fuzz-corpus#227).
