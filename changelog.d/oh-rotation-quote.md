### Testing

- FuzzAzureRefValidation now checks accept and refuse against an independent boundary-aware allowlist reference (with boundary/non-ASCII/empty-entry seeds); 11 oracle-health plants for the SQL quoting helpers, ValidateAzureRef and the ALTER ROLE statement, all detected.
