import React from 'react';

// Where the howto files live. The page itself is static text so it renders with no network;
// only following the link needs one.
const HOWTO_BASE = 'https://github.com/keyorixhq/keyorix/blob/main/docs/';

interface HowtoPageProps {
    title: string;
    summary: string;
    description: string;
    howtoFile: string;
    howtoLabel: string;
}

export const HowtoPage: React.FC<HowtoPageProps> = ({ title, summary, description, howtoFile, howtoLabel }) => (
    <div className="max-w-2xl mx-auto px-6 py-8">
        <div className="mb-8">
            <h1 className="text-2xl font-bold tracking-tight" style={{ color: 'var(--text-primary)' }}>
                {title}
            </h1>
            <p className="mt-1 text-sm" style={{ color: 'var(--text-muted)' }}>
                {summary}
            </p>
        </div>

        <p className="text-sm" style={{ color: 'var(--text-secondary)' }} data-testid="howto-description">
            {description}
        </p>
        <p className="mt-4 text-sm" style={{ color: 'var(--text-secondary)' }}>
            Setup steps:{' '}
            <a
                href={`${HOWTO_BASE}${howtoFile}`}
                target="_blank"
                rel="noreferrer"
                className="font-medium underline"
                style={{ color: 'var(--accent-text)' }}
            >
                {howtoLabel}
            </a>
            {'.'}
        </p>
    </div>
);
