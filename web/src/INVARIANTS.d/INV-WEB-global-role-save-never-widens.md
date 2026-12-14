- **INV-WEB-global-role-save-never-widens** The global role editor in the admin Users page
  never pre-checks or sends (`PUT /users/{id}/roles` without a project_id) a role whose only
  grants are narrower than install-wide (an environment or a project scope). The check is keyed
  by the grant's own role id, so it holds even when the role is missing from the cached roles
  catalogue. A role also held install-wide stays editable. Why: #5309 and WEB-ROLE-GLOBAL-TAILS-1
  — the global save replaces the exact global scope, so sending a narrow-only role would widen it
  to every project. Guard: `pages/admin/__tests__/AdminPage.test.tsx` (`with scoped grants`:
  environment-scoped, direct project-scoped, role missing from the catalogue, and a role held
  both globally and at an environment). **Not covered**: servers that send no scope fields on
  `GET /users/{id}/roles` (the older name-based membership rule applies, which needs the
  catalogue entry).
