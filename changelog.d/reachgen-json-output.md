### Internal

- `scripts/fuzzing/reachgen`'s CLI gained a `-json` flag: writes every scanned
  entry (covered and uncovered, trusted and untrusted) as structured JSON,
  including each call site's enclosing Keyorix package/function, for a
  downstream reconciler to join against a call graph. No existing flag's
  behaviour changed.
