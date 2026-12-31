import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import { resolve } from 'node:path';

export default defineConfig({
    plugins: [react()],
    resolve: {
        alias: { '@': resolve(import.meta.dirname, './src') },
    },
    test: {
        globals: true,
        environment: 'jsdom',
        setupFiles: ['./src/test/setup.ts'],
        css: true,
        // The 5 s default fails a different handful of files (eslint-driven guards, the OpenAPI drift
        // engine, heavy page renders) whenever the machine is loaded, and they pass when it is not.
        // 30 s absorbs that load; a test that really hangs still fails, just later.
        testTimeout: 30_000,
        hookTimeout: 30_000,
        exclude: ['**/node_modules/**', '**/dist/**', 'e2e/**'],
        coverage: {
            provider: 'v8',
            reporter: ['text', 'lcov'],
            reportsDirectory: './coverage',
            exclude: ['src/test/**', '**/__tests__/**', '**/*.test.*'],
        },
    },
});
