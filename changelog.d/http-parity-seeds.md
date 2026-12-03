### Testing

- The gRPC/REST authorization parity fuzzer gains seeds where a read-only principal attempts update, delete, create and role-assign, so those denials are compared on both transports on every run.
