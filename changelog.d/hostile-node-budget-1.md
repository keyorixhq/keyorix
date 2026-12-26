### Testing
- **Hostile-server test helper: mutated JSON bodies are capped at 200,000 nodes.** The fake server's own body build (an oversized list of small objects, then a cross-copy) allocated about 335 MB inside the call under test and the O4 bounded-work oracle charged it to the machine-token command, which itself read about 10 MB. The O4 limit is unchanged. Test helper only, no product code.
