# Client state (Zustand)

Server state lives in React Query; these stores hold client-only state. All are re-exported from `index.ts`.

- `authStore.ts` (`useAuthStore`): login, logout, MFA challenge, impersonation and session expiry. The session token is never persisted (`__tests__/sessionTokenNeverPersisted.test.ts`, `__tests__/persistNoCredentials.test.ts`).
- `uiStore.ts` (`useUIStore`): sidebar, active modal, theme, expanded sidebar groups.
- `projectMruStore.ts` (`useProjectMruStore`): most-recently-used project IDs for the project switcher (ADR-018), kept in localStorage.

Tests are in `__tests__/`; run them with `pnpm test --run src/store`.
