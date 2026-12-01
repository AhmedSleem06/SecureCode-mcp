import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

vi.mock('../src/attack/verifyLoop', () => ({
    runVerifyLoop: vi.fn(),
}));

vi.mock('../src/attack/agentScanLoop', () => ({
    runAgentScan: vi.fn(),
}));

vi.mock('../src/attack/fixVerifyLoop', () => ({
    runFixVerifyLoop: vi.fn(),
}));

vi.mock('../src/api/client', async (importOriginal) => {
    const actual: any = await importOriginal();
    return {
        ...actual,
        ApiClient: vi.fn().mockImplementation(() => ({ postJson: vi.fn() })),
    };
});

vi.mock('../src/project-map/mapContext', () => ({
    getEndpointContextForFile: vi.fn().mockResolvedValue([]),
    getRelatedFilesForFile: vi.fn().mockResolvedValue([]),
    getMap: vi.fn().mockResolvedValue(null),
}));

import { runVerifyLoop } from '../src/attack/verifyLoop';
import { runAgentScan } from '../src/attack/agentScanLoop';
import { ApiClient } from '../src/api/client';
import { toolAgentScan } from '../src/tools/agentScan';

const CODE = 'export function handler(req: any, res: any) {\n    return db.query("SELECT " + req.body.id);\n}\n';
const REVIEW_PATH = '/agent/scan/assurance/review';

function finding(overrides: Record<string, unknown> = {}) {
    return { type: 'sql_injection', line: 2, lineEnd: 2, evidence: 'db.query("SELECT " + req.body.id)', why: 'user input concatenated into SQL', severity: 'high', confidence: 90, ...overrides };
}

function agentResult(overrides: Record<string, unknown> = {}) {
    return {
        runId: 'run-1', status: 'completed', terminationReason: 'agent_finish', findings: [], transcript: [], investigationNotes: [], coverageGaps: [],
        stepsUsed: 5, stepsGranted: 40, extensionsGranted: 0, costSpentUsd: 0.1, summary: 'done', creditsUsed: 5, baseCredits: 5, maxCredits: 15, creditExtensionsGranted: 0,
        ...overrides,
    } as any;
}

let workspaceRoot: string;
let postJson: ReturnType<typeof vi.fn>;

function serverWithReview(reviews: unknown[]) {
    postJson = vi.fn(async (p: string) => {
        if (p === '/agent/scan/close') return { settlement: { creditsRefunded: 0, creditsUsed: 5 } };
        if (p === REVIEW_PATH) return { reviews, overallAssessment: 'ok', costUsd: 0.07 };
        return {};
    });
    vi.mocked(ApiClient).mockImplementation(() => ({ postJson }) as any);
}

async function runScan() {
    const ctx: any = { workspaceRoot, apiUrl: 'https://api.usesecurecode.tech', apiToken: 'test-token' };
    return toolAgentScan(ctx, { filePath: 'app.ts', language: 'typescript', _skipFix: true, _noCache: true }) as Promise<any>;
}

describe('findings the reviewer never saw get one review at the end of the scan', () => {
    beforeEach(() => {
        workspaceRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'securecode-final-review-'));
        fs.writeFileSync(path.join(workspaceRoot, 'app.ts'), CODE);
        vi.clearAllMocks();
        vi.mocked(runVerifyLoop).mockResolvedValue({ verdict: 'PROVEN', reason: 'exploit reproduced', roundsUsed: 1 } as any);
    });

    afterEach(() => {
        fs.rmSync(workspaceRoot, { recursive: true, force: true });
    });

    it('a standard-mode finding left not-reviewed (reviewer already ran once) is reviewed and keeps its original severity', async () => {
        serverWithReview([{ findingIndex: 0, verdict: 'overrated', suggestedSeverity: 'low', reason: 'needs a user-installed look-alike server' }]);
        vi.mocked(runAgentScan).mockResolvedValue(agentResult({
            findings: [finding({ aiReview: { status: 'not-reviewed', reason: 'not reviewed: an earlier finish was reviewed and sent back' } })],
        }));

        const r = await runScan();

        expect(postJson.mock.calls.filter(c => c[0] === REVIEW_PATH)).toHaveLength(1);
        const f = r.agentFindings[0];
        expect(f.aiReview).toMatchObject({ status: 'reviewed', verdict: 'overrated' });
        expect(f.severity).toBe('low');
        expect(f.originalSeverity).toBe('high');
        expect(r.reviewCounts).toEqual({ reviewed: 1, notReviewed: 0, unknown: 0 });
    });

    it('findings the reviewer already saw are not sent again (correct behaviour still passes)', async () => {
        serverWithReview([]);
        vi.mocked(runAgentScan).mockResolvedValue(agentResult({ findings: [finding({ aiReview: { status: 'reviewed' } })] }));

        const r = await runScan();

        expect(postJson.mock.calls.filter(c => c[0] === REVIEW_PATH)).toHaveLength(0);
        expect(r.agentFindings[0].aiReview).toEqual({ status: 'reviewed' });
        expect(r.agentFindings[0].severity).toBe('high');
    });

    it('a failed review leaves the finding as it was, still marked not-reviewed', async () => {
        postJson = vi.fn(async (p: string) => {
            if (p === '/agent/scan/close') return { settlement: { creditsRefunded: 0, creditsUsed: 5 } };
            if (p === REVIEW_PATH) throw new Error('review unavailable');
            return {};
        });
        vi.mocked(ApiClient).mockImplementation(() => ({ postJson }) as any);
        vi.mocked(runAgentScan).mockResolvedValue(agentResult({
            findings: [finding({ aiReview: { status: 'not-reviewed', reason: 'not reviewed: the scan reached its last step' } })],
        }));

        const r = await runScan();

        expect(r.agentFindings[0].aiReview.status).toBe('not-reviewed');
        expect(r.agentFindings[0].severity).toBe('high');
        expect(r.terminationReason).toBe('agent_finish');
    });
});
