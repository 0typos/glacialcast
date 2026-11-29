# Protocol Golden Vectors

`protocol-v10.json` fixes deterministic native stream and session encodings for
independent implementations and accidental-format-change tests. It contains
test-only identities and keys and must never be used for a real stream.

The protocol unit tests consume this vector directly. Review any
byte-level difference deliberately and increment the affected format version
when the canonical representation changes.
