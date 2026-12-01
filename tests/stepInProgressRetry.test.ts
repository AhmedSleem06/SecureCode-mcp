import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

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
import { ApiClient, ApiClientError } from '../src/api/client';
import { executeAction, executeReadFileAction, executeFlowAction, extractFunctionBoundaries } from '../src/attack/agentScanExecutor';

const ctx = { workspaceRoot: '/tmp/securecode-step-retry-test', apiUrl: 'http://localhost:3000', apiToken: 'test' };
const budget = { stepsRemaining: 40, costSpentUsd: 0, costCapUsd: 4.0, stepsGranted: 40, hardMaxSteps: 80, extensionsGranted: 0 };
const evidenceHarness = { gateMode: 'evidence', fullReadWindow: 3, reReadPolicy: 'coverage' };
const startResp = () => ({ runId: 'run-1', budget, scanCredits: 95, refundId: 'r1', harness: evidenceHarness });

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

function make409() {
    return new ApiClientError(409, 'STEP_IN_PROGRESS', 'Step is still in progress', undefined);
}

function make400() {
    return new ApiClientError(400, 'VALIDATION_ERROR', 'Invalid action: missing field X', undefined);
}

const small = { filePath: 'small.ts', language: 'typescript', fileContent: linesContent(100) };

describe('409 STEP_IN_PROGRESS retry', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        vi.useFakeTimers();
    });

    afterEach(() => {
        vi.useRealTimers();
    });

    it('retries twice on 409 then succeeds — no error in transcript, stepsUsed excludes the waits', async () => {
        setupExecutors(100);
        const mockFn = vi.fn();
        mockFn
            .mockResolvedValueOnce(startResp())
            .mockRejectedValueOnce(make409())
            .mockRejectedValueOnce(make409())
            .mockResolvedValueOnce(step({ type: 'finish', findings: [], summary: 'done', selfCritique: 'ok' }, 38))
            .mockResolvedValue({ settlement: { creditsRefunded: 0, creditsUsed: 5 } });
        (ApiClient as any).mockImplementation(() => ({ postJson: mockFn }));

        const promise = runAgentScan(ctx, small, {});
        await vi.advanceTimersByTimeAsync(5_000);
        await vi.advanceTimersByTimeAsync(15_000);
        const result = await promise;

        expect(result.status).toBe('completed');
        expect(result.terminationReason).toBe('agent_finish');
        const errorEvents = result.transcript.filter((t: any) =>
            t.action?.type === 'system_event' && t.action?.eventType === 'error' && t.observation?.includes('rejected'));
        expect(errorEvents).toHaveLength(0);
        expect(result.stepsUsed).toBe(1);
    });

    it('a 400 validation error still produces the system_event error (correct behaviour still passes)', async () => {
        setupExecutors(100);
        const mockFn = vi.fn();
        mockFn
            .mockResolvedValueOnce(startResp())
            .mockRejectedValueOnce(make400())
            .mockResolvedValueOnce(step({ type: 'finish', findings: [], summary: 'done', selfCritique: 'ok' }, 37))
            .mockResolvedValue({ settlement: { creditsRefunded: 0, creditsUsed: 5 } });
        (ApiClient as any).mockImplementation(() => ({ postJson: mockFn }));

        const result = await runAgentScan(ctx, small, {});

        expect(result.status).toBe('completed');
        const errorEvents = result.transcript.filter((t: any) =>
            t.action?.type === 'system_event' && t.action?.eventType === 'error' && t.observation?.includes('rejected'));
        expect(errorEvents).toHaveLength(1);
        expect(errorEvents[0].observation).toContain('Invalid action');
    });
});
