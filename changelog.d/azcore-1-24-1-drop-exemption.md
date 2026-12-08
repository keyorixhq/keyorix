### Dependencies

- azcore v1.24.1 (carries Azure/azure-sdk-for-go#28096: nested JSON error bodies are no longer pretty-printed eagerly). The resguard-budget exemption for that shape (`KnownAzcoreNestedErrorBody`) is removed and the pinned test now asserts the nested body stays as cheap as a flat one.
