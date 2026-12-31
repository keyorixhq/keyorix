// What the SDKs & CLI page tells a developer to type. Kept apart from the page so the guard
// (__tests__/sdksPageGuard.test.ts) checks the same strings the page renders against
// docs/sdks.md; the snippets themselves live verbatim in ./sdk-snippets/*.txt so they can be
// copied out, built and run as they are.
import goSnippet from './sdk-snippets/go.txt?raw';
import pythonSnippet from './sdk-snippets/python.txt?raw';
import nodeSnippet from './sdk-snippets/node.txt?raw';
import javaSnippet from './sdk-snippets/java.txt?raw';

export const SDK_REPO_URL = 'https://github.com/keyorixhq/keyorix-sdks';
export const SDK_DOCS_URL = 'https://github.com/keyorixhq/keyorix/blob/main/docs/sdks.md';

// Registry names. The Go module and the PyPI package resolve; the npm and Maven names are
// declared in the SDK manifests but not published yet (docs/sdks.md, "Installing"), so the page
// names them as unpublished and never shows them in an install command.
export const SDK_PACKAGES = {
    goModule: 'github.com/keyorixhq/keyorix-sdks/go',
    pypi: 'keyorix',
    npm: '@keyorixhq/sdk',
    maven: 'com.keyorix:keyorix-sdk',
} as const;

export const CLI_COMMANDS = {
    install: 'curl -L https://raw.githubusercontent.com/keyorixhq/keyorix/main/install.sh | sh',
    login: 'keyorix login --server https://your-server:8080 --username admin',
    // secret create without --project/--environment stores into the default project's
    // development environment, so run reads that environment too.
    createAndRun:
        'keyorix secret create --name db-password --from-file ./db-password.txt\n' +
        'keyorix run --env development --var DATABASE_URL=db-password -- node app.js',
};

export interface SdkLanguage {
    language: string;
    install: string;
    // Extra setup shown after the install command (Java: the pom.xml dependency).
    setup?: string;
    snippet: string;
}

export const SDK_LANGUAGES: SdkLanguage[] = [
    {
        language: 'Go',
        install: `go get ${SDK_PACKAGES.goModule}`,
        snippet: goSnippet,
    },
    {
        language: 'Python',
        install: `pip install ${SDK_PACKAGES.pypi}`,
        snippet: pythonSnippet,
    },
    {
        language: 'Node.js',
        install:
            'git clone https://github.com/keyorixhq/keyorix-sdks.git\n' +
            'npm pack ./keyorix-sdks/node\n' +
            'npm install ./keyorixhq-sdk-*.tgz',
        snippet: nodeSnippet,
    },
    {
        language: 'Java',
        install:
            'git clone https://github.com/keyorixhq/keyorix-sdks.git\n' +
            'mvn -f keyorix-sdks/java install -DskipTests',
        setup:
            '<dependency>\n' +
            '    <groupId>com.keyorix</groupId>\n' +
            '    <artifactId>keyorix-sdk</artifactId>\n' +
            '    <version>0.4.0</version>\n' +
            '</dependency>',
        snippet: javaSnippet,
    },
];
