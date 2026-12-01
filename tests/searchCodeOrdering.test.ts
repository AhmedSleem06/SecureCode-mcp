import { describe, it, expect } from 'vitest';
import { orderHits, formatSearchResult } from '../src/utils/searchCode';

const hit = (p: string, line = 1) => ({ path: p, line, text: 'match' });

describe('orderHits', () => {
    it('puts production files first and test files last', () => {
        const r = orderHits([hit('src/a.test.ts'), hit('src/tests/b.ts'), hit('src/acp/Adapter.ts'), hit('src/__tests__/c.ts'), hit('src/main.ts')], 50);
        expect(r.hits.map(h => h.path)).toEqual(['src/acp/Adapter.ts', 'src/main.ts', 'src/a.test.ts', 'src/tests/b.ts', 'src/__tests__/c.ts']);
        expect(r.hiddenTestHits).toBe(0);
    });
    it('drops test hits first when over the limit and says how many', () => {
        const many = [...Array.from({ length: 49 }, (_, i) => hit(`src/x${i}.test.ts`)), hit('src/acp/Adapter.ts'), hit('src/main.ts')];
        const r = orderHits(many, 50);
        expect(r.hits.slice(0, 2).map(h => h.path)).toEqual(['src/acp/Adapter.ts', 'src/main.ts']);
        expect(r.hiddenTestHits).toBe(1);
        expect(formatSearchResult({ hits: r.hits, total: many.length, truncated: true, hiddenTestHits: r.hiddenTestHits })).toContain('1 test-file match(es) not shown');
    });
    it('keeps the order of a list without test files (correct behaviour still passes)', () => {
        const r = orderHits([hit('b.ts'), hit('a.ts')], 50);
        expect(r.hits.map(h => h.path)).toEqual(['b.ts', 'a.ts']);
    });
});
