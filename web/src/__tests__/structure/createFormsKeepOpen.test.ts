// A create form (a <Modal> titled "New …", "Create …" or "Invite …") does not close on an outside
// click: a stray click used to throw away what the user had typed. Cancel, the close button and
// Esc still close it. There is no draft and no browser storage, so closing discards the input,
// which is why the outside click must not do it by accident.
//
// Parsed with the TypeScript compiler API over every non-test .ts/.tsx file under src/.
// Not covered: a create form that is not a <Modal> with a literal "New/Create/Invite" title (a
// title built elsewhere, a differently named component), and dialogs that merely contain a form
// but are titled otherwise (Edit, Share, Rotate). Those keep the default behaviour on purpose.
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const webRoot = resolve(import.meta.dirname, '../../..');
const srcRoot = join(webRoot, 'src');

const CREATE_TITLE = /['"`]\s*(New|Create|Invite)\b/;

const isTestFile = (rel: string) =>
    /\.test\.tsx?$/.test(rel) || rel.split('/').includes('__tests__') || rel.startsWith('src/test/');

function sourceFiles(dir: string): string[] {
    const out: string[] = [];
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = join(dir, entry.name);
        if (entry.isDirectory()) {
            out.push(...sourceFiles(full));
        } else if (/\.tsx$/.test(entry.name)) {
            const rel = relative(webRoot, full).split('\\').join('/');
            if (!isTestFile(rel)) out.push(rel);
        }
    }
    return out;
}

/** Create-titled <Modal>s that can still be dismissed by an outside click. */
function createModalsClosingOnOutsideClick(file: string, text: string): string[] {
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
    const found: string[] = [];
    const visit = (node: ts.Node) => {
        if (
            (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) &&
            node.tagName.getText(sf) === 'Modal'
        ) {
            const attrs = node.attributes.properties.filter(ts.isJsxAttribute);
            const title = attrs.find((a) => a.name.getText(sf) === 'title');
            if (title?.initializer && CREATE_TITLE.test(title.initializer.getText(sf))) {
                const close = attrs.find((a) => a.name.getText(sf) === 'closeOnOverlayClick');
                const init = close?.initializer;
                // `closeOnOverlayClick` (bare = true), `={true}` or no prop: closes on outside click.
                // `={false}` and a computed value (e.g. `{!!editing}`, off for the create case) are kept.
                const closes = !close || !init || init.getText(sf) === '{true}';
                if (closes) {
                    const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
                    found.push(`${file}:${line + 1} ${title.initializer.getText(sf)}`);
                }
            }
        }
        ts.forEachChild(node, visit);
    };
    visit(sf);
    return found;
}

describe('create forms do not close on an outside click', () => {
    it('every create-titled <Modal> sets closeOnOverlayClick off', () => {
        const offenders = sourceFiles(srcRoot).flatMap((rel) =>
            createModalsClosingOnOutsideClick(rel, readFileSync(join(webRoot, rel), 'utf8'))
        );
        expect(offenders).toEqual([]);
    });

    it('calibration: the check flags a create modal left on the default and accepts one that opts out', () => {
        const bad = `const A = () => <Modal isOpen onClose={f} title="New Thing"><form /></Modal>;`;
        const good = `const A = () => <Modal isOpen onClose={f} title="New Thing" closeOnOverlayClick={false}><form /></Modal>;`;
        const edit = `const A = () => <Modal isOpen onClose={f} title="Edit Thing"><form /></Modal>;`;
        const mixed = `const A = () => <Modal isOpen onClose={f} title={e ? 'Edit' : 'New Thing'}><form /></Modal>;`;
        expect(createModalsClosingOnOutsideClick('x.tsx', bad)).toHaveLength(1);
        expect(createModalsClosingOnOutsideClick('x.tsx', good)).toHaveLength(0);
        expect(createModalsClosingOnOutsideClick('x.tsx', edit)).toHaveLength(0);
        expect(createModalsClosingOnOutsideClick('x.tsx', mixed)).toHaveLength(1);
    });
});
