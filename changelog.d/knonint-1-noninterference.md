### Testing
- **A non-interference oracle checks that one principal's activity in a project is invisible to a principal with no membership in it.** `FuzzNonInterference` and `TestNonInterference_*` restore two stores from one image, apply a sequence of operations in one, and compare a fixed probe script run as a non-member on both. See `docs/fuzzing/noninterference.md`.
