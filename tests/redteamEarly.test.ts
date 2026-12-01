import { describe, it, expect, beforeEach, vi } from 'vitest';

vi.mock('../src/api/client', async (importOriginal) => {
    const actual: any = await importOriginal();
    return {
        ...actual,
        ApiClient: vi.fn().mockImplementation(() => ({
            postJson: vi.fn(),
        })),
    };
});

vi.mock('../src/attack/agentScanExecutor', () => ({
    executeAction: vi.fn(),
    executeReadFileAction: vi.fn(),
    executeFlowAction: vi.fn(),
    extractFunctionBoundaries: vi.fn(),
    createRunTestsRefusalTracker: () => ({ counts: new Map(), disabled: false }),
}));

import { runAgentScan } from '../src/attack/agentScanLoop';
import { ApiClient } from '../src/api/client';
import { executeAction, executeReadFileAction, executeFlowAction, extractFunctionBoundaries } from '../src/attack/agentScanExecutor';

const ctx = { workspaceRoot: '/tmp/securecode-redteam-early-test', apiUrl: 'http://localhost:3000', apiToken: 'test' };
const budget = { stepsRemaining: 40, costSpentUsd: 0, costCapUsd: 4.0, stepsGranted: 40, hardMaxSteps: 80, extensionsGranted: 0 };
const evidenceHarness = { gateMode: 'evidence', fullReadWindow: 3, reReadPolicy: 'coverage', scanMode: 'assurance' };
const standardHarness = { gateMode: 'evidence', fullReadWindow: 3, reReadPolicy: 'coverage' };

function startResp(harness: unknown = evidenceHarness) {
    return { runId: 'run-1', budget, scanCredits: 95, refundId: 'r1', harness };
}

function step(next: any, remaining: number, extra: Record<string, unknown> = {}) {
    return { next, costUsd: 0.01, tokens: 100, degraded: false, costCapped: false, stepsRemaining: remaining, ...extra };
}

function linesContent(total: number): string {
    return Array.from({ length: total }, (_, i) => `const v${i + 1} = ${i + 1};`).join('\n');
}

function setupExecutors(totalLines: number) {
    (executeReadFileAction as any).mockImplementation(async (action: any) => ({
        observation: `lines ${action.startLine}-${action.endLine}`,
        actualStart: action.startLine ?? 1,
        actualEnd: action.endLine ?? totalLines,
        totalLines,
        truncated: false,
    }));
    (executeAction as any).mockResolvedValue('ok');
    (executeFlowAction as any).mockResolvedValue({
        observation: 'flow result',
        flowResult: { status: 'confirmed', hops: [], truncated: false },
    });
    (extractFunctionBoundaries as any).mockResolvedValue(null);
}

function planResp(cellCount: number) {
    const cells = Array.from({ length: cellCount }, (_, i) => ({
        id: `c${i + 1}`,
        entryId: 'e1',
        inputId: 'i1',
        targetId: 's1',
        attackType: 'idor',
        title: `cell c${i + 1}`,
        risk: 5,
        source: 'seed',
        status: 'open',
    }));
    return { cells, scenarios: [], costUsd: 0.01 };
}

function redteamResp(newCells: unknown[] = [], justification = 'Looks good') {
    return { newCells, newScenarios: [], nothingMissed: newCells.length === 0, justification, costUsd: 0.01 };
}

function newHighRiskCell(id: string) {
    return { id, entryId: 'e2', inputId: 'i2', targetId: 's2', attackType: 'ssrf', title: `new cell ${id}`, risk: 4, source: 'redteam', status: 'open' };
}

const small = { filePath: 'small.ts', language: 'typescript', fileContent: linesContent(100) };

const stepBodies = (mockFn: any) => (mockFn.mock.calls as any[]).filter(c => c[0] === '/agent/scan/step').map(c => c[1]);
const redteamCalls = (mockFn: any) => (mockFn.mock.calls as any[]).filter(c => c[0] === '/agent/scan/assurance/redteam');

describe('early red-team round in assurance mode', () => {
    beforeEach(() => vi.clearAllMocks());

    it('first finish at 50% budget: red-team called before gate, returns no new cells → scan finishes; red team called exactly once', async () => {
        setupExecutors(100);
        const mockFn = vi.fn();
        mockFn
            .mockResolvedValueOnce(startResp())
            .mockResolvedValueOnce(planResp(2))
            .mockResolvedValueOnce(step({
                type: 'finish',
                findings: [],
                summary: 'done',
                selfCritique: 'ok',
                cellUpdates: [
                    { cellId: 'c1', status: 'safe', closure: 'traced', evidenceLines: [10] },
                    { cellId: 'c2', status: 'safe', closure: 'traced', evidenceLines: [20] },
                ],
            }, 20))
            .mockResolvedValueOnce(redteamResp())
            .mockResolvedValue({ settlement: { creditsRefunded: 0, creditsUsed: 5 } });
        (ApiClient as any).mockImplementation(() => ({ postJson: mockFn }));

        const result = await runAgentScan(ctx, small, { requestedMode: 'assurance' });

        expect(result.status).toBe('completed');
        expect(result.terminationReason).toBe('agent_finish');
        const rtCalls = redteamCalls(mockFn);
        expect(rtCalls).toHaveLength(1);
        expect(rtCalls[0][1].round).toBe(1);
    });

    it('red team returns a new risk-4 cell → investigation continues and red team not called again in round 1', async () => {
        setupExecutors(100);
        const mockFn = vi.fn();
        mockFn
            .mockResolvedValueOnce(startResp())
            .mockResolvedValueOnce(planResp(1))
            .mockResolvedValueOnce(step({
                type: 'finish',
                findings: [],
                summary: 'first attempt',
                selfCritique: 'ok',
                cellUpdates: [{ cellId: 'c1', status: 'safe', closure: 'traced', evidenceLines: [10] }],
            }, 20))
            .mockResolvedValueOnce(redteamResp([newHighRiskCell('rt1')], 'Found SSRF gap'))
            .mockResolvedValueOnce(step({ type: 'search_code', pattern: 'ssrf', rationale: 'investigate new cell' }, 19))
            .mockResolvedValueOnce(step({
                type: 'finish',
                findings: [],
                summary: 'done after redteam',
                selfCritique: 'ok',
                cellUpdates: [{ cellId: 'rt1', status: 'safe', closure: 'traced', evidenceLines: [50] }],
            }, 18))
            .mockResolvedValueOnce(redteamResp([], 'All covered'))
            .mockResolvedValue({ settlement: { creditsRefunded: 0, creditsUsed: 10 } });
        (ApiClient as any).mockImplementation(() => ({ postJson: mockFn }));

        const result = await runAgentScan(ctx, small, { requestedMode: 'assurance' });

        expect(result.status).toBe('completed');
        const rtCalls = redteamCalls(mockFn);
        expect(rtCalls).toHaveLength(2);
        expect(rtCalls[0][1].round).toBe(1);
        expect(rtCalls[1][1].round).toBe(2);
        const rtEvents = result.transcript.filter((t: any) =>
            t.action?.type === 'system_event' && t.observation?.includes('RED TEAM ROUND 1'));
        expect(rtEvents).toHaveLength(1);
        expect(rtEvents[0].observation).toContain('1 new cell(s) added');
    });

    it('standard (non-assurance) scan never calls the red-team endpoint', async () => {
        setupExecutors(100);
        const mockFn = vi.fn();
        mockFn
            .mockResolvedValueOnce(startResp(standardHarness))
            .mockResolvedValueOnce(step({
                type: 'finish',
                findings: [],
                summary: 'done',
                selfCritique: 'ok',
            }, 38))
            .mockResolvedValue({ settlement: { creditsRefunded: 0, creditsUsed: 5 } });
        (ApiClient as any).mockImplementation(() => ({ postJson: mockFn }));

        const result = await runAgentScan(ctx, small, {});

        expect(result.status).toBe('completed');
        const rtCalls = redteamCalls(mockFn);
        expect(rtCalls).toHaveLength(0);
    });

    it('assurance scan at 95% budget at first finish skips red team with stopReason budget', async () => {
        setupExecutors(100);
        const mockFn = vi.fn();
        mockFn
            .mockResolvedValueOnce(startResp())
            .mockResolvedValueOnce(planResp(1))
            .mockResolvedValueOnce(step({
                type: 'finish',
                findings: [],
                summary: 'done',
                selfCritique: 'ok',
                cellUpdates: [{ cellId: 'c1', status: 'safe', closure: 'traced', evidenceLines: [10] }],
            }, 2, { costUsd: 3.8 }))
            .mockResolvedValue({ settlement: { creditsRefunded: 0, creditsUsed: 5 } });
        (ApiClient as any).mockImplementation(() => ({ postJson: mockFn }));

        const result = await runAgentScan(ctx, small, {
            requestedMode: 'assurance',
            budget: { ...budget, costCapUsd: 4.0, costSpentUsd: 3.8 },
        });

        expect(result.status).toBe('completed');
        const rtCalls = redteamCalls(mockFn);
        expect(rtCalls).toHaveLength(0);
    });
});
