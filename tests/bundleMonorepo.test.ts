import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { pathToFileURL } from 'url';
import { bundleScript } from '../src/utils/verificationSandbox';

const localRuntimePath = (p: string, kind: string) => (kind.startsWith('require') ? p : pathToFileURL(p).href);

function write(file: string, text: string) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
}

async function runBundle(ws: string, test: string): Promise<string> {
    const r = await bundleScript(test, ws, path.join(ws, '.securecode'), localRuntimePath);
    if (!r.ok) throw new Error(r.error);
    return execFileSync(process.execPath, [r.outPath!], { cwd: ws, encoding: 'utf8' }).trim();
}

describe('bundleScript in a workspace monorepo', () => {
    let ws: string;
    beforeAll(() => {
        ws = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-mono-'));
        write(path.join(ws, 'package.json'), JSON.stringify({ name: 'ws', private: true }));
        write(path.join(ws, 'packages/lib/package.json'), JSON.stringify({ name: '@ws/lib', type: 'module', exports: { '.': { import: './src/index.ts' } } }));
        write(path.join(ws, 'packages/lib/src/index.ts'), 'export const twice = (n: number): number => n * 2;\n');
        write(path.join(ws, 'apps/app/package.json'), JSON.stringify({ name: 'app', type: 'module' }));
        fs.mkdirSync(path.join(ws, 'apps/app/node_modules/@ws'), { recursive: true });
        fs.symlinkSync(path.join(ws, 'packages/lib'), path.join(ws, 'apps/app/node_modules/@ws/lib'), 'junction');
        write(path.join(ws, 'apps/app/node_modules/dep-here/package.json'), JSON.stringify({ name: 'dep-here', type: 'module', exports: './index.js' }));
        write(path.join(ws, 'apps/app/node_modules/dep-here/index.js'), "export const tag = 'dep-ok';\n");
        write(path.join(ws, 'apps/app/src/target.ts'), "import { twice } from '@ws/lib';\nimport { tag } from 'dep-here';\nexport const run = (): string => `${tag}:${twice(21)}`;\n");
        write(path.join(ws, '.securecode/attack-test.mjs'), "import { run } from '../apps/app/src/target.ts';\nconsole.log(run());\n");
    });

    afterAll(() => {
        try { fs.rmSync(ws, { recursive: true, force: true }); } catch {}
    });

    it('loads a workspace package linked only inside the app and a dependency installed only in the app', async () => {
        expect(await runBundle(ws, path.join(ws, '.securecode/attack-test.mjs'))).toBe('dep-ok:42');
    });
});

describe('bundleScript in a single-package project (correct behaviour still passes)', () => {
    it('loads a normal dependency from the root node_modules', async () => {
        const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-single-'));
        try {
            write(path.join(ws, 'package.json'), JSON.stringify({ name: 'single', type: 'module' }));
            write(path.join(ws, 'node_modules/plain-dep/package.json'), JSON.stringify({ name: 'plain-dep', type: 'module', exports: './index.js' }));
            write(path.join(ws, 'node_modules/plain-dep/index.js'), "export const v = 'plain-ok';\n");
            write(path.join(ws, 'src/target.ts'), "import { v } from 'plain-dep';\nexport const run = (): string => v;\n");
            write(path.join(ws, '.securecode/attack-test.mjs'), "import { run } from '../src/target.ts';\nconsole.log(run());\n");
            expect(await runBundle(ws, path.join(ws, '.securecode/attack-test.mjs'))).toBe('plain-ok');
        } finally {
            try { fs.rmSync(ws, { recursive: true, force: true }); } catch {}
        }
    });

    it('loads a subpath of a root node_modules package', async () => {
        const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-single-sub-'));
        try {
            write(path.join(ws, 'package.json'), JSON.stringify({ name: 'single-sub', type: 'module' }));
            write(path.join(ws, 'node_modules/my-pkg/package.json'), JSON.stringify({
                name: 'my-pkg', type: 'module',
                exports: { '.': './index.js', './utils': './utils.js' },
            }));
            write(path.join(ws, 'node_modules/my-pkg/index.js'), "export const main = 'main-ok';\n");
            write(path.join(ws, 'node_modules/my-pkg/utils.js'), "export const util = 'util-ok';\n");
            write(path.join(ws, 'src/target.ts'), "import { util } from 'my-pkg/utils';\nexport const run = (): string => util;\n");
            write(path.join(ws, '.securecode/attack-test.mjs'), "import { run } from '../src/target.ts';\nconsole.log(run());\n");
            expect(await runBundle(ws, path.join(ws, '.securecode/attack-test.mjs'))).toBe('util-ok');
        } finally {
            try { fs.rmSync(ws, { recursive: true, force: true }); } catch {}
        }
    });
});

describe('bundleScript handles subpath exports', () => {
    it('resolves an external subpath export', async () => {
        const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-ext-sub-'));
        try {
            write(path.join(ws, 'package.json'), JSON.stringify({ name: 'ws-ext-sub', private: true, type: 'module' }));
            write(path.join(ws, 'node_modules/dep-here/package.json'), JSON.stringify({
                name: 'dep-here', type: 'module',
                exports: { '.': './index.js', './sub': './sub.js' },
            }));
            write(path.join(ws, 'node_modules/dep-here/index.js'), "export const tag = 'root';\n");
            write(path.join(ws, 'node_modules/dep-here/sub.js'), "export const subTag = 'sub-ok';\n");
            write(path.join(ws, 'src/target.ts'), "import { subTag } from 'dep-here/sub';\nexport const run = (): string => subTag;\n");
            write(path.join(ws, '.securecode/attack-test.mjs'), "import { run } from '../src/target.ts';\nconsole.log(run());\n");
            expect(await runBundle(ws, path.join(ws, '.securecode/attack-test.mjs'))).toBe('sub-ok');
        } finally {
            try { fs.rmSync(ws, { recursive: true, force: true }); } catch {}
        }
    });

    it('resolves a workspace package subpath export', async () => {
        const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-ws-sub-'));
        try {
            write(path.join(ws, 'package.json'), JSON.stringify({ name: 'ws-ws-sub', private: true }));
            write(path.join(ws, 'packages/lib/package.json'), JSON.stringify({
                name: '@ws/lib', type: 'module',
                exports: {
                    '.': { import: './src/index.ts' },
                    './extra': { import: './src/extra.ts' },
                },
            }));
            write(path.join(ws, 'packages/lib/src/index.ts'), 'export const main = 10;\n');
            write(path.join(ws, 'packages/lib/src/extra.ts'), 'export const extra = (n: number): number => n + 5;\n');
            write(path.join(ws, 'apps/app/package.json'), JSON.stringify({ name: 'app', type: 'module' }));
            fs.mkdirSync(path.join(ws, 'apps/app/node_modules/@ws'), { recursive: true });
            fs.symlinkSync(path.join(ws, 'packages/lib'), path.join(ws, 'apps/app/node_modules/@ws/lib'), 'junction');
            write(path.join(ws, 'apps/app/src/target.ts'), "import { extra } from '@ws/lib/extra';\nexport const run = (): string => String(extra(7));\n");
            write(path.join(ws, '.securecode/attack-test.mjs'), "import { run } from '../apps/app/src/target.ts';\nconsole.log(run());\n");
            expect(await runBundle(ws, path.join(ws, '.securecode/attack-test.mjs'))).toBe('12');
        } finally {
            try { fs.rmSync(ws, { recursive: true, force: true }); } catch {}
        }
    });
});

describe('bundleScript handles nested export conditions', () => {
    it('picks the ESM entry from nested import/require conditions', async () => {
        const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-nested-cond-'));
        try {
            write(path.join(ws, 'package.json'), JSON.stringify({ name: 'ws-nested', private: true, type: 'module' }));
            write(path.join(ws, 'node_modules/cond-pkg/package.json'), JSON.stringify({
                name: 'cond-pkg', type: 'module',
                exports: {
                    '.': {
                        import: { default: './esm.js' },
                        require: './cjs.cjs',
                    },
                },
            }));
            write(path.join(ws, 'node_modules/cond-pkg/esm.js'), "export const mode = 'esm-ok';\n");
            write(path.join(ws, 'node_modules/cond-pkg/cjs.cjs'), "module.exports.mode = 'cjs';\n");
            write(path.join(ws, 'src/target.ts'), "import { mode } from 'cond-pkg';\nexport const run = (): string => mode;\n");
            write(path.join(ws, '.securecode/attack-test.mjs'), "import { run } from '../src/target.ts';\nconsole.log(run());\n");
            expect(await runBundle(ws, path.join(ws, '.securecode/attack-test.mjs'))).toBe('esm-ok');
        } finally {
            try { fs.rmSync(ws, { recursive: true, force: true }); } catch {}
        }
    });
});
