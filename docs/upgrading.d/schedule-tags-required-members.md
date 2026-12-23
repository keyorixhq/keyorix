## `PUT /api/v1/secrets/{id}/schedule` and `PUT /api/v1/secrets/{id}/tags` refuse a missing required member

The OpenAPI spec already declared `allowed_days`, `start_hour` and `end_hour` (schedule) and `tags` (tags) required and non-null, but the server read an absent or `null` member as a zero value. A schedule request without `start_hour` opened the access window at midnight, and a tags request without `tags` replaced the secret's tags with an empty list. Both now answer HTTP 400 with the member's name, before anything is stored.

An explicit `"start_hour": 0` and an explicit `"tags": []` are still valid (the first opens the window at midnight on purpose, the second clears the tags). `timezone` stays optional and defaults to `UTC`.

The Keyorix CLI (`keyorix secret set-schedule`, `keyorix secret tags --set ""`) and the web UI already send every member, so they are unaffected. A script or SDK call that omitted one of these members, or sent it as `null`, must now send it. For a script that cleared tags by sending `{}` or `{"tags": null}`, send `{"tags": []}`.
