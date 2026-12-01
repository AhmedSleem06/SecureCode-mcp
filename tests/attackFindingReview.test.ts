import { describe, it, expect, vi, beforeEach } from 'vitest';
import { reviewAttackTestFindings } from '../src/tools/agentScan';

const postJson = vi.fn();
const mockClient = { postJson } as any;

function finding(overrides: Record<string, any> = {}) {
    return {
        line: 10,
        type: 'sql_injection',
        severity: 'high',
        confidence: 85,
        evidence: 'concat sql',
        why: 'user input in query',
        proven: 'INCONCLUSIVE' as const,
        provenReason: 'scenario test',
        aiReview: { status: 'not-reviewed' as const, reason: 'found by an attack test after the AI review' },
        ...overrides,
    };
}

const baseOpts = {
    client: mockClient,
    runId: 'run-1',
    filePath: 'app.ts',
    language: 'typescript',
    code: 'const x = 1;',
};

beforeEach(() => {
    postJson.mockReset();
});

describe('reviewAttackTestFindings', () => {
    it('confirmed verdict: sets reviewed status, severity unchanged', async () => {
        const f = finding();
        postJson.mockResolvedValueOnce({
            reviews: [{ findingIndex: 0, verdict: 'confirmed', suggestedSeverity: 'high', reason: 'real vuln' }],
            overallAssessment: 'ok',
            costUsd: 0.05,
        });
        const result = await reviewAttackTestFindings({ ...baseOpts, findings: [f] });

        expect(f.aiReview).toEqual({ status: 'reviewed', verdict: 'confirmed', reason: 'real vuln' });
        expect(f.severity).toBe('high');
        expect(f.originalSeverity).toBeUndefined();
        expect(f.openQuestions).toBeUndefined();
        expect(result.costUsd).toBe(0.05);
    });

    it('overrated verdict: downgrades severity, keeps original', async () => {
        const f = finding({ severity: 'critical' });
        postJson.mockResolvedValueOnce({
            reviews: [{ findingIndex: 0, verdict: 'overrated', suggestedSeverity: 'medium', reason: 'overstated' }],
            overallAssessment: 'ok',
            costUsd: 0.03,
        });
        await reviewAttackTestFindings({ ...baseOpts, findings: [f] });

        expect(f.aiReview).toEqual({ status: 'reviewed', verdict: 'overrated', reason: 'overstated' });
        expect(f.severity).toBe('medium');
        expect(f.originalSeverity).toBe('critical');
    });

    it('not_reachable verdict: sets info severity, adds openQuestions', async () => {
        const f = finding({ severity: 'high' });
        postJson.mockResolvedValueOnce({
            reviews: [{ findingIndex: 0, verdict: 'not_reachable', suggestedSeverity: 'info', reason: 'dead code path' }],
            overallAssessment: 'ok',
            costUsd: 0.02,
        });
        await reviewAttackTestFindings({ ...baseOpts, findings: [f] });

        expect(f.aiReview).toEqual({ status: 'reviewed', verdict: 'not_reachable', reason: 'dead code path' });
        expect(f.severity).toBe('low');
        expect(f.originalSeverity).toBe('high');
        expect(f.openQuestions).toEqual(['dead code path']);
    });

    it('unsure verdict: severity unchanged, adds openQuestions', async () => {
        const f = finding();
        postJson.mockResolvedValueOnce({
            reviews: [{ findingIndex: 0, verdict: 'unsure', suggestedSeverity: 'high', reason: 'need more context' }],
            overallAssessment: 'ok',
            costUsd: 0.01,
        });
        await reviewAttackTestFindings({ ...baseOpts, findings: [f] });

        expect(f.aiReview).toEqual({ status: 'reviewed', verdict: 'unsure', reason: 'need more context' });
        expect(f.severity).toBe('high');
        expect(f.originalSeverity).toBeUndefined();
        expect(f.openQuestions).toEqual(['need more context']);
    });

    it('failure leaves findings not-reviewed', async () => {
        const f = finding();
        postJson.mockRejectedValueOnce(new Error('network down'));

        await expect(reviewAttackTestFindings({ ...baseOpts, findings: [f] })).rejects.toThrow('network down');
        expect(f.aiReview).toEqual({ status: 'not-reviewed', reason: 'found by an attack test after the AI review' });
        expect(f.severity).toBe('high');
    });

    it('no call when there are no not-reviewed findings', async () => {
        const f = finding({ aiReview: { status: 'reviewed', reason: 'already done' } });
        const result = await reviewAttackTestFindings({ ...baseOpts, findings: [f] });

        expect(postJson).not.toHaveBeenCalled();
        expect(result.costUsd).toBe(0);
    });

    it('max 20 findings sent', async () => {
        const findings = Array.from({ length: 25 }, (_, i) => finding({ line: i + 1 }));
        postJson.mockResolvedValueOnce({
            reviews: Array.from({ length: 20 }, (_, i) => ({
                findingIndex: i, verdict: 'confirmed', suggestedSeverity: 'high', reason: 'ok',
            })),
            overallAssessment: 'ok',
            costUsd: 0.5,
        });
        await reviewAttackTestFindings({ ...baseOpts, findings });

        const payload = postJson.mock.calls[0][1];
        expect(payload.findings).toHaveLength(20);
        expect(findings[0].aiReview?.status).toBe('reviewed');
        expect(findings[19].aiReview?.status).toBe('reviewed');
        expect(findings[20].aiReview?.status).toBe('not-reviewed');
    });

    it('reviews missing for a finding leave it not-reviewed', async () => {
        const findings = [finding({ line: 1 }), finding({ line: 2 })];
        postJson.mockResolvedValueOnce({
            reviews: [{ findingIndex: 0, verdict: 'confirmed', suggestedSeverity: 'high', reason: 'ok' }],
            overallAssessment: 'partial',
            costUsd: 0.02,
        });
        await reviewAttackTestFindings({ ...baseOpts, findings });

        expect(findings[0].aiReview?.status).toBe('reviewed');
        expect(findings[1].aiReview?.status).toBe('not-reviewed');
    });

    it('passes investigation notes and cell notes as context', async () => {
        const f = finding();
        postJson.mockResolvedValueOnce({
            reviews: [{ findingIndex: 0, verdict: 'confirmed', suggestedSeverity: 'high', reason: 'ok' }],
            overallAssessment: 'ok',
            costUsd: 0.01,
        });
        await reviewAttackTestFindings({
            ...baseOpts,
            findings: [f],
            investigationNotes: [{ title: 'Auth check', detail: 'missing on /admin' }],
            cellNotes: ['IDOR on user endpoint'],
        });

        const payload = postJson.mock.calls[0][1];
        expect(payload.context.notes).toEqual(['Auth check: missing on /admin']);
        expect(payload.context.cellNotes).toEqual(['IDOR on user endpoint']);
    });

    it('not_reachable appends to existing openQuestions', async () => {
        const f = finding({ openQuestions: ['existing question'] });
        postJson.mockResolvedValueOnce({
            reviews: [{ findingIndex: 0, verdict: 'not_reachable', suggestedSeverity: 'info', reason: 'dead code' }],
            overallAssessment: 'ok',
            costUsd: 0.01,
        });
        await reviewAttackTestFindings({ ...baseOpts, findings: [f] });

        expect(f.openQuestions).toEqual(['existing question', 'dead code']);
    });
});
