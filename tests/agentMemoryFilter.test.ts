import { describe, it, expect } from 'vitest';
import { formatMemoryForPrompt, type AgentMemory, type InvestigationMemoryEntry, type CoverageGapMemoryEntry, type FalsePositiveEntry, type KnownFactEntry } from '../src/project-map/agentMemory';

function fp(file: string, i: number): FalsePositiveEntry {
    return { id: `fp_${i}`, findingType: 'sqli', file, line: i, evidenceHash: `h${i}`, pattern: `pattern-${i}`, reason: `reason-${i}`, addedAt: new Date().toISOString() };
}

function fact(i: number): KnownFactEntry {
    return { id: `fact_${i}`, fact: `fact-${i}`, source: `src/x.ts:${i}`, addedAt: new Date().toISOString() };
}

function note(file: string, i: number): InvestigationMemoryEntry {
    return { id: `note_${i}`, kind: 'investigation-note', title: `note-${file}-${i}`, detail: `detail-${i}`, file, line: i, verificationLevel: 'suspected', requiredEvidence: [], priority: 'medium', createdAt: new Date().toISOString(), lastSeenAt: new Date().toISOString(), status: 'open' };
}

function gap(file: string | undefined, i: number): CoverageGapMemoryEntry {
    return { id: `gap_${i}`, kind: 'coverage-gap', title: `gap-${i}`, detail: `detail-${i}`, file, line: i, requiredEvidence: [], suggestedNextAction: 'scan', priority: 'medium', createdAt: new Date().toISOString(), lastSeenAt: new Date().toISOString(), status: 'open' };
}

function mem(overrides: Partial<AgentMemory> = {}): AgentMemory {
    return { version: 2, falsePositives: [], knownFacts: [], investigationNotes: [], coverageGaps: [], ...overrides };
}

describe('formatMemoryForPrompt file filtering (Task 11)', () => {
    it('with files option, keeps only notes/gaps for those files plus file-less ones', () => {
        const m = mem({
            investigationNotes: [note('a.ts', 1), note('b.ts', 2), note('c.ts', 3)],
            coverageGaps: [gap('a.ts', 1), gap('b.ts', 2), gap(undefined, 3)],
            falsePositives: [fp('a.ts', 1), fp('z.ts', 2)],
            knownFacts: [fact(1)],
        });
        const out = formatMemoryForPrompt(m, { files: ['a.ts'] });
        expect(out).toContain('note-a.ts-1');
        expect(out).not.toContain('note-b.ts-2');
        expect(out).not.toContain('note-c.ts-3');
        expect(out).toContain('gap-1');
        expect(out).not.toContain('gap-2');
        expect(out).toContain('gap-3');
        expect(out).toContain('False positives');
        expect(out).toContain('Known facts');
    });

    it('without opts, returns the same output as before (correct behaviour still passes)', () => {
        const m = mem({
            investigationNotes: [note('a.ts', 1), note('b.ts', 2)],
            coverageGaps: [gap('c.ts', 1)],
            falsePositives: [fp('a.ts', 1)],
            knownFacts: [fact(1)],
        });
        const full = formatMemoryForPrompt(m);
        expect(full).toContain('note-a.ts-1');
        expect(full).toContain('note-b.ts-2');
        expect(full).toContain('gap-1');
    });

    it('caps output at maxChars with most recent first', () => {
        const notes: InvestigationMemoryEntry[] = [];
        for (let i = 0; i < 100; i++) {
            const n = note('a.ts', i);
            n.detail = 'x'.repeat(200);
            n.lastSeenAt = new Date(Date.now() - (100 - i) * 1000).toISOString();
            notes.push(n);
        }
        const m = mem({ investigationNotes: notes });
        const out = formatMemoryForPrompt(m, { files: ['a.ts'], maxChars: 6000 });
        expect(out.length).toBeLessThanOrEqual(6000);
        expect(out).toContain('note-a.ts-99');
    });
});
