import React, { useState } from 'react';
import { Link } from 'react-router';
import { ClipboardDocumentIcon, CheckIcon } from '@heroicons/react/24/outline';
import { copyToClipboard } from '../../utils';
import { ROUTES } from '../../constants';
import { CLI_COMMANDS, SDK_DOCS_URL, SDK_LANGUAGES, SDK_REPO_URL, type SdkLanguage } from './sdksContent';

interface SectionCardProps {
    title: string;
    children: React.ReactNode;
}

const SectionCard: React.FC<SectionCardProps> = ({ title, children }) => (
    <div
        className="rounded-xl border overflow-hidden mb-6"
        style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface)' }}
    >
        <div className="px-6 py-4 border-b" style={{ borderColor: 'var(--border)' }}>
            <h2 className="text-sm font-semibold uppercase tracking-widest" style={{ color: 'var(--text-muted)' }}>
                {title}
            </h2>
        </div>
        <div className="px-6 py-5 space-y-4">{children}</div>
    </div>
);

const CodeBlock: React.FC<{ code: string }> = ({ code }) => {
    const [copied, setCopied] = useState(false);

    const copy = async () => {
        await copyToClipboard(code);
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
    };

    return (
        <div className="relative group">
            <pre
                className="text-xs rounded-lg p-3 overflow-x-auto"
                style={{
                    backgroundColor: 'var(--bg-app)',
                    border: '1px solid var(--border)',
                    color: 'var(--text-primary)',
                }}
            >
                <code>{code}</code>
            </pre>
            <button
                type="button"
                onClick={copy}
                aria-label="Copy to clipboard"
                className="absolute top-2 right-2 p-1.5 rounded-md transition-colors"
                style={{ backgroundColor: 'var(--bg-surface)', color: 'var(--text-muted)' }}
            >
                {copied ? <CheckIcon className="h-4 w-4" /> : <ClipboardDocumentIcon className="h-4 w-4" />}
            </button>
        </div>
    );
};

const SdkExample: React.FC<SdkLanguage> = ({ language, install, setup, snippet }) => (
    <div>
        <h3 className="text-sm font-medium mb-2" style={{ color: 'var(--text-primary)' }}>
            {language}
        </h3>
        <div className="space-y-2">
            <CodeBlock code={install} />
            {setup && <CodeBlock code={setup} />}
            <CodeBlock code={snippet} />
        </div>
    </div>
);

const linkClass = 'font-medium underline';
const linkStyle = { color: 'var(--accent-text)' };
const calloutStyle = { backgroundColor: 'var(--accent-subtle)', color: 'var(--text-secondary)' };

export const SdksPage: React.FC = () => (
    <div className="max-w-2xl mx-auto px-6 py-8">
        <div className="mb-8">
            <h1 className="text-2xl font-bold tracking-tight" style={{ color: 'var(--text-primary)' }}>
                SDKs & CLI
            </h1>
            <p className="mt-1 text-sm" style={{ color: 'var(--text-muted)' }}>
                Fetch secrets directly from your applications and scripts — zero hardcoded credentials.
            </p>
        </div>

        <SectionCard title="CLI">
            <div>
                <p className="text-sm mb-2" style={{ color: 'var(--text-secondary)' }}>
                    Install
                </p>
                <CodeBlock code={CLI_COMMANDS.install} />
            </div>
            <div>
                <p className="text-sm mb-2" style={{ color: 'var(--text-secondary)' }}>
                    Log in to your server (the password is asked for at a hidden prompt, never put on the command line)
                </p>
                <CodeBlock code={CLI_COMMANDS.login} />
            </div>
            <div>
                <p className="text-sm mb-2" style={{ color: 'var(--text-secondary)' }}>
                    Create a secret from a file (or add --interactive for a hidden prompt) and run your app with it
                    injected as an environment variable
                </p>
                <CodeBlock code={CLI_COMMANDS.createAndRun} />
            </div>
            <div className="rounded-lg p-3 text-sm" style={calloutStyle}>
                For scripts you run as yourself you can skip the login: create a{' '}
                <Link to={ROUTES.PROFILE} className={linkClass} style={linkStyle}>
                    Personal Access Token
                </Link>{' '}
                in Profile → API Tokens and set it as KEYORIX_TOKEN. It can be scoped and revoked independently of your
                password.
            </div>
        </SectionCard>

        <SectionCard title="SDKs">
            <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
                An application signs in with a machine identity token, never a user&apos;s password. In{' '}
                <Link to={ROUTES.PROJECTS} className={linkClass} style={linkStyle}>
                    your project
                </Link>{' '}
                → Members → Machine identities, add an identity, grant it the project_viewer role for the environment it
                reads (enough to read secret values), and issue a token. Give the application the token and your
                server&apos;s URL as KEYORIX_TOKEN and KEYORIX_SERVER from your deployment&apos;s secret store.
            </p>
            <div className="rounded-lg p-3 text-sm" style={calloutStyle}>
                Go and Python install from their registries. The npm and Maven Central packages are not published yet,
                so Node.js and Java install from the{' '}
                <a href={SDK_REPO_URL} target="_blank" rel="noreferrer" className={linkClass} style={linkStyle}>
                    keyorix-sdks
                </a>{' '}
                repository. KEYORIX_SERVER must be an https:// URL (for example https://your-server:8080); the SDKs
                accept plain http:// only for localhost, for a local test.
            </div>
            {SDK_LANGUAGES.map((sdk) => (
                <SdkExample key={sdk.language} {...sdk} />
            ))}
            <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
                Error types, private CAs and timeouts are in the{' '}
                <a href={SDK_DOCS_URL} target="_blank" rel="noreferrer" className={linkClass} style={linkStyle}>
                    SDK guide
                </a>
                {'.'}
            </p>
        </SectionCard>

        <SectionCard title="API reference">
            <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
                Every SDK and the CLI talk to the same REST API. Browse the full, interactive reference on your server
                at{' '}
                <a href="/swagger" target="_blank" rel="noreferrer" className={linkClass} style={linkStyle}>
                    /swagger
                </a>
                {'.'}
            </p>
        </SectionCard>
    </div>
);
