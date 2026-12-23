### Fixed

- rotation: the GCP service-account key executor, at the 10-key cap, now evicts only a
  disabled key. With every key enabled it refuses the rotation with an explicit, retryable
  error and deletes and creates nothing (it used to delete the oldest enabled key before
  creating, with no compensation if the create failed); it never calls `DeleteKey("")` to
  free a slot (#5630).
