## SCIM manages only the groups it created

SCIM group endpoints (`/scim/v2/Groups`) now act only on groups that the SCIM create path (`POST /scim/v2/Groups`) made. Every other group is native. A SCIM token gets `404` on any native group, exactly as for an id that does not exist, and `GET /scim/v2/Groups` does not list native groups. This applies to reads, rename (`PUT`/`PATCH`), member changes and `DELETE`. Before this change, a SCIM token could rename or delete any group and read its name (#5370, #5363).

**Every existing group becomes native.** The upgrade adds `groups.scim_managed` (default `false`) and backfills nothing. It does not guess from the audit log, because rows there can be missing. That includes groups your IdP created before the upgrade. Restoring a backup taken before this release has the same effect: every group in it is native. After the upgrade, the IdP gets `404` when it updates one of those groups. If it then tries to re-create the group, it gets `409` because the name is taken. Nothing is renamed or deleted in either case.

**Adopting a group the IdP should manage.** Decide which groups the IdP owns. To find candidates, look for groups that have a `scim.group_provisioned` audit event:

```sql
SELECT id, event_time, description FROM audit_events
WHERE event_type = 'scim.group_provisioned' ORDER BY event_time;
```

A row there is a hint, not proof: the group may since have been taken over by hand. With the server stopped, mark each adopted group:

```sql
UPDATE groups SET scim_managed = true WHERE id = <group id>;
```

Then restart the server. On the next sync the IdP manages that group again: its name, members that SCIM provisioned, and deletion. Members added natively are still never touched by SCIM. Adopting a group gives the IdP the power to rename and delete it, so adopt only groups the IdP should own. To hand a group back, set `scim_managed = false` the same way.

**Schema epoch 14.** One defaulted column is added (`groups.scim_managed`). A rolling upgrade is safe, but until every replica runs this release, older replicas still let SCIM act on native groups, and groups they create through SCIM are native.
