### Fixed

- Creating a project (REST `POST /api/v1/projects` and gRPC `ProjectService.CreateProject`) no longer reports success when one of its environments could not be created. The environments are now part of the create: if one fails, the whole create fails with an error and nothing is left behind, so a retry starts clean. Before, the project was committed without that environment and the caller was told the create succeeded; only the server log and a `project.environment_seed_failed` audit row recorded the gap. An environment name given twice in `environments` is created once.
