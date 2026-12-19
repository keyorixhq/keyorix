# docs/ratchet/waivers.d

One file per waived weakening of a bound registered in `../bounds.tsv` (`internal/guardrules/ratchet.go`).
Name `<id>.<from>-<to>.tsv`, one tab-separated row:

    id	from	to	pr	reason

`to` may be `removed`. A waiver covers exactly one move (this id, this base value, this new value);
it is history after the PR merges. Needs a reviewer who agrees the bound should weaken: prefer fixing the guard input.
