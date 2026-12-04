### Fixed

- A secret tag with leading or trailing whitespace (a tab, or a pasted trailing CR/LF) is trimmed again instead of answering 400. The control-character check added for fuzz-corpus#227 ran before the trim; it now runs on the trimmed value, so only a control character inside the tag (NUL, an inner tab or newline) is refused. The same validator serves REST, gRPC and secret templates (#5066).
