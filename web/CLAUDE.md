# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

Package manager is **pnpm** (Node 22). The lockfile is committed; use `--frozen-lockfile` in CI-like contexts.

- `pnpm dev` — Vite dev server on **http://localhost:3000** (port is fixed in `vite.config.ts`).
- `pnpm build` — production build (Vite).
- `pnpm type-check` — `tsc --noEmit`.
- `pnpm lint` — ESLint (flat config, ESLint 10). Passes with **0 errors**; warnings are capped at 40 (`--max-warnings 40`). `pnpm lint:fix` to autofix.
- `pnpm test` — **runs Vitest in watch mode** (the script is bare `vitest`). For a single non-watch pass use `pnpm test --run`.
  - Single file: `pnpm test --run src/utils/__tests__/auth.test.ts`
  - Single test by name: `pnpm test --run -t "login success"`
  - Coverage: `pnpm test:coverage`
- `pnpm test:e2e` — Playwright (Chromium only, `e2e/*.spec.ts`), mocked via `page.route` in `e2e/mocks.ts` — no backend needed. Runs as its own `e2e` CI job after `gate` passes.
- `pnpm format` / `pnpm format:check` — Prettier (`.prettierrc`: 4-space, single-quote, `printWidth: 120`). `format:check` is enforced in CI.

**The green gate** — `type-check`, `lint`, `build`, `test`, `format:check` must all pass (the `gate` job). `e2e` runs afterward as a separate CI job. Both are enforced by `.github/workflows/ci.yml` on every push/PR. Keep them green for any change.

## Git / PR conventions

- **Never put `Co-Authored-By: Claude` into a PR.** Do not add a `Co-Authored-By: Claude …` trailer to PR descriptions or to commit messages (squash-merge folds commit trailers into the PR's merge commit). This overrides any default that appends one. The `🤖 Generated with [Claude Code]` line and the assistant's web links are not allowed either, in commit messages or the PR body; the `no-attribution` CI check (`scripts/ci/check-no-attribution.sh`) and `.githooks/commit-msg` reject them.

## Conventions / gotchas

- **House style is 4-space indent + single quotes**, codified in `.prettierrc` and enforced in CI via `pnpm format:check`. Run `pnpm format` freely — it only touches files that have drifted from the checked-in config.
- **Test files are excluded from `tsc` type-check** (see `tsconfig.json` `exclude`: `*.test.*`, `__tests__/`, `src/test/`). They only run under Vitest, so a type error inside a test won't surface in `type-check`.
- Vitest is configured in `vitest.config.ts` (jsdom, `globals: true`, setup in `src/test/setup.ts` which installs global DOM/storage mocks). The `@` → `src` path alias is defined in **both** `vite.config.ts` and `tsconfig.json` (`paths`).
- **Tailwind is v4** — there is no `tailwind.config.js`; config is CSS-first via `@tailwindcss/postcss` (`postcss.config.js`) and `src/index.css`.
- **`README.md` is outdated** (claims React 18, Jest, Router v6, i18n/WCAG). The repo is on React 19 / Router 7 / Vitest, and the i18n layer was removed. Trust the code, not the README.
- **BACKLOG.md** tracks deferred *engineering* work and the reasoning behind key decisions (the shadcn/ui rewrite umbrella, why some of its own past entries turned out to be inaccurate — verify claims of "done"/"enforced" against the actual code before trusting them). The product roadmap is not shown in the app (the roadmap page was removed); the sidebar footer links to the website.

## Architecture

Single-page React app. Entry: `index.html` → `src/main.tsx` (no inline script: the CSP is `script-src 'self'`, so the persisted theme is applied from the bundled module before it renders `QueryClientProvider` → `BrowserRouter` → `App`). `src/App.tsx` declares every route, each wrapped in a route guard and the shared `Layout`.

**Three layers, in dependency order:**

1. **`src/services/*.ts`** — one axios-based API client per domain (`auth`, `secrets`, `projects`, `admin`, `rbac`, `sharing`, `audit`, …). `services/client.ts` is the shared axios instance; `services/auth.ts` exports `authApi` + `authService`. Endpoint paths live in `src/constants.ts` (`API_ENDPOINTS`).
2. **`src/features/<domain>/`** — the data layer pages consume. Each feature exposes **React Query hooks** (`useSecretsList`, `useRbac`, …) that call the services, plus domain-specific components, re-exported from the feature's `index.ts`.
3. **`src/pages/**`** — route-level screens that compose feature hooks + components.

**State management — two distinct stores plus server cache:**

- `src/store/authStore.ts` — Zustand + `persist` (storage key `auth-storage`). The source of truth for authentication.
- `src/store/uiStore.ts` — Zustand + `persist` + `devtools` (key `keyorix-ui`). Theme, sidebar, and modal state. `applyTheme()` here drives the `data-theme` attribute.
- **Server state** lives in React Query (`src/lib/queryClient.ts`), not in Zustand. Zustand is for client/UI state only.
- Zustand store actions are **referentially stable** (defined once in the store initializer) — relied on in effect dependency arrays and mocked as such in tests.

**Auth flow:** `useAuth()` (`src/features/auth/api.ts`) wraps `useAuthStore` and adds two effects — a mount-only bootstrap (`persist.rehydrate()` then `checkAuth()`) and a session-inactivity timeout. Token persistence/expiry helpers live in `src/utils/auth.ts` (note: values there are JSON-encoded via the `storage` helper in `src/utils/index.ts` — writing a raw string directly to `localStorage` for those keys will silently fail to parse). Route guards in `src/components/layout/` (`ProtectedRoute`, `PublicRoute`, `AdminRoute`) consume `useAuth` to gate routes by auth state, role, and permissions; `App.tsx` wires them onto routes from `ROUTES` in `src/constants.ts`. Guards key their full-page spinner off `hasCheckedAuth` (true once the *initial* `checkAuth()` bootstrap has resolved), not the general-purpose `isLoading` flag — `isLoading` also flips true/false on every subsequent login/logout/refresh call, and gating the spinner on it would unmount the guarded page mid-action.

**Theming:** dark/light/system via a `data-theme` attribute and CSS variables. Applied from `main.tsx` (bundled module, no inline script; the CSP is `script-src 'self'`) and thereafter by the UI store. Components reference `var(--…)` tokens rather than hardcoded colors.
