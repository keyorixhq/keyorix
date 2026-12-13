## `audit.anchor_publication.dir`: a relative or unclean path is now refused at config load

Only servers with `audit.anchor_publication.dir` set are affected, and only if the value is not an
absolute, clean path.

- **Before.** The config accepted any string. A relative path (`anchors`, `./anchors`) was refused
  later only if the start-up directory check failed on it; otherwise it was mis-resolved, following
  the working directory of whichever process started the server.
- **Now.** `keyorix-server` refuses to start (and `keyorix-server admin diagnose` and `admin migrate`
  refuse the config) with
  `audit.anchor_publication.dir must be an absolute path` or
  `audit.anchor_publication.dir must be a clean path (no '..', '.', repeated or trailing separators)`;
  the second message names the cleaned path to use.
- **What to do.** Set the key to an absolute path without `..`, `.`, doubled or trailing slashes, for
  example `/var/lib/keyorix-anchors` (not `/var/lib/keyorix-anchors/`). An empty or absent key (publication
  off) stays valid. The Helm chart already renders a clean absolute path.
- The start-up check that the directory exists, can be read and is writable is unchanged.
