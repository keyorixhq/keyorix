### Testing
- The stream oracles for the yaml decoder entry no longer compare chunkings of input that holds a byte-order mark after the stream start (a BOM is only defined at the start); the midstream check still runs on it and all other input is still compared.
