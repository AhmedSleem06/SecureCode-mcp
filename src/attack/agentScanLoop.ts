/**
 * Scan agent loop driver — the MCP-side loop that drives the scan agent.
 *
 * Mirrors agentLoop.ts (the attack agent) but with scan tools instead of
 * HTTP probes. The API is a stateless per-step brain; this loop owns the
 * transcript, the filesystem, and the tool execution.
 *
 * Flow:
 *   1. POST /agent/scan/start → { runId, budget }
 *   2. while (true):
 *        POST /agent/scan/step { runId, target, transcript, budget }
 *        ← { next: action | null }
 *        if null → done (capped or completed)
 *        if finish → done with findings
 *        execute action locally → observation
 *        push { action, observation } into transcript
 *   3. return result
 */

import { ApiClient, ApiClientError, describeApiError } from '../api/client';
import type { ServerContext } from '../mcp/types';
import { executeAction, executeReadFileAction, executeFlowAction, createRunTestsRefusalTracker, type ExecuteActionOptions, type RunTestsRefusalTracker } from './agentScanExecutor';
import { AgentTraceLogger } from './agentTrace';
import { InvestigationState, promptShownRange, uncoveredWithin, coverageReReadCheck, formatCoverageReReadObservation, type DeliveredRead, type LineRange } from './investigationState';
import { selectInvestigationProfile, extractRoleFromArchitectureContext, suggestedChecks } from './investigationProfiles';
import { createInvestigationTasksFromRisks } from '../project-map/architectureContext';
import { looksLikeContractOnly, resolveImplementation, formatImplementationResolution } from '../project-map/implementationResolver';
import { isEquivalentSearchIntent, normalizeSearchPattern } from './searchIntent';
import {
    createScanRunState,
    transitionScanPhase,
    terminateScan,
    isScanTerminal,
    canExecuteWork,
    type ScanRunState,
} from './scanState';
import { EvidenceLedger } from './evidenceLedger';
import { WorkItemQueue, createArchitectureRiskWorkItem, createHandlerReviewWorkItem } from './workItem';
import { HandlerInventory } from '../project-map/handlerInventory';
import { CandidateStore } from './candidateStore';
import { schedule as schedulerDecision, actionFingerprint } from './scanScheduler';
import { createLlmHealthMonitor } from './llmHealth';
import { evaluateFinishGate, newFinishLoopTracker, trackFinishRejection, finishLoopEscaped, isLandingBudget, rangeHasHighPriorityCode, unresolvedOpenLeads, leadCoverageGap, candidateLinesDelivered } from './finishGate';
import { redactText } from './report';
import { QualityMetricsTracker } from './qualityMetrics';
import { extractFunctionBoundaries } from './agentScanExecutor';
import { GridState, type LineRange as GridLineRange, type AssuranceResult, type AttackTestSummary } from '../assurance/gridState';
import { buildFileInventory } from '../assurance/fileInventory';
import type { FileInventory } from '../assurance/types';
import {
    validateStartResponse,
    validateStepResponse,
    type ValidationResult,
} from './protocolValidator';
import {
    AGENT_SCAN_DEFAULTS,
    clampHarnessSettings,
    defaultClientCapabilities,
    findingReviewFromStep,
    type AgentActionConstraint,
    type AgentHarnessSettings,
    type AgentLead,
    type AgentScanAction,
    type AgentScanBudget,
    type AgentScanCapReason,
    type AgentScanFinding,
    type AgentScanFinishAction,
    type AgentScanFunctionMapEntry,
    type AgentScanResult,
    type AgentScanRunStatus,
    type AgentScanSegment,
    type AgentScanServerBudget,
    type AgentScanStartResponse,
    type AgentScanStepRequest,
    type AgentScanStepResponse,
    type AgentScanTarget,
    type AgentScanTranscriptStep,
    type FindingAiReview,
    type InvestigationNote,
    type TerminationReason,
} from './agentScanProtocol';
import { closeAgentScanRun, capReasonSummary } from './agentScanCredits';
import { hasStructureSupport } from '../project-map/capabilityRegistry';
import { shouldRunRedteam, redteamBudgetFraction } from '../assurance/redteamPolicy';

export interface AgentScanOptions {
    budget?: Partial<AgentScanBudget>;
    signal?: AbortSignal;
    onProgress?: (stepsTaken: number, maxSteps: number, message: string) => void;
    deferClose?: boolean;
    segment?: AgentScanSegment;
    role?: string;
    requestedMode?: 'standard' | 'assurance';
    deepScanRunId?: string;
}

const SEGMENT_EDGE_TOLERANCE_LINES = 5;
const FUNCTION_MAP_MAX_ENTRIES = 200;

export function buildFunctionMap(boundaries: { name: string; startLine: number; endLine: number }[] | undefined): AgentScanFunctionMapEntry[] {
    if (!boundaries || boundaries.length === 0) return [];
    const sorted = [...boundaries].sort((a, b) => a.startLine - b.startLine || b.endLine - a.endLine);
    const outermost: AgentScanFunctionMapEntry[] = [];
    let coverEnd = 0;
    for (const fn of sorted) {
        if (fn.startLine > coverEnd) {
            outermost.push({ name: fn.name, startLine: fn.startLine, endLine: fn.endLine });
            coverEnd = fn.endLine;
        }
    }
    return outermost.slice(0, FUNCTION_MAP_MAX_ENTRIES);
}

/**
 * Split findings for a part of a split file: findings inside the part (or
 * within a few lines of its edges) stay findings; the rest become notes
 * naming the part, since another part's scan owns them.
 */
export function partitionSegmentFindings(
    findings: AgentScanFinding[],
    segment: AgentScanSegment | undefined,
    filePath: string,
): { inRange: AgentScanFinding[]; notes: InvestigationNote[] } {
    if (!segment) return { inRange: findings, notes: [] };
    const lo = segment.startLine - SEGMENT_EDGE_TOLERANCE_LINES;
    const hi = segment.endLine + SEGMENT_EDGE_TOLERANCE_LINES;
    const inRange: AgentScanFinding[] = [];
    const notes: InvestigationNote[] = [];
    for (const finding of findings) {
        const line = typeof finding.line === 'number' ? finding.line : NaN;
        if (!Number.isFinite(line) || (line >= lo && line <= hi)) {
            inRange.push(finding);
            continue;
        }
        notes.push({
            title: `Outside this part (lines ${segment.startLine}–${segment.endLine}): ${finding.type} at line ${line}`,
            detail: [finding.why, finding.evidence].filter(Boolean).join(' — '),
            file: filePath,
            line,
            lineEnd: finding.lineEnd,
            verificationLevel: finding.verificationLevel ?? 'logic-confirmed',
            rootCauseId: finding.rootCause?.rootCauseId,
            requiredEvidence: [`Confirm in the scan of the part that contains line ${line}`],
            priority: finding.severity === 'critical' || finding.severity === 'high' ? 'high' : 'medium',
        });
    }
    return { inRange, notes };
}

function formatLineRanges(ranges: LineRange[]): string {
    return ranges.map(r => r.start === r.end ? `${r.start}` : `${r.start}–${r.end}`).join(', ');
}

export async function runAgentScan(
    ctx: ServerContext,
    target: AgentScanTarget,
    options: AgentScanOptions = {},
): Promise<AgentScanResult> {
    const client = new ApiClient({ baseUrl: ctx.apiUrl, token: ctx.apiToken });
    const budget: AgentScanBudget = {
        stepsRemaining: options.budget?.stepsRemaining ?? AGENT_SCAN_DEFAULTS.initialSteps,
        costSpentUsd: options.budget?.costSpentUsd ?? 0,
        costCapUsd: options.budget?.costCapUsd ?? AGENT_SCAN_DEFAULTS.costCapUsd,
        stepsGranted: options.budget?.stepsGranted ?? AGENT_SCAN_DEFAULTS.initialSteps,
        hardMaxSteps: options.budget?.hardMaxSteps ?? AGENT_SCAN_DEFAULTS.hardMaxSteps,
        extensionsGranted: options.budget?.extensionsGranted ?? 0,
    };

    const startTime = Date.now();
    const wallClockMs = AGENT_SCAN_DEFAULTS.wallClockMs;
    let stepsTaken = 0;
    let costSpentUsd = 0;
        let stepsGranted = budget.stepsGranted;
        let extensionsGranted = budget.extensionsGranted;
        let meaningfulProgressSinceLastExtension = false;
    let activeRunId: string | null = null;
    let serverBudget: AgentScanServerBudget | undefined;
    let capReason: AgentScanCapReason | undefined;
    let landing = false;
    let stepsDelivered = 0;
    const segment = options.segment;

    const attachCredits = (result: AgentScanResult): AgentScanResult => {
        if (activeRunId && options.deferClose) result.runId = activeRunId;
        if (capReason) result.capReason = capReason;
        if (segment) result.segment = { ...segment };
        if (serverBudget) {
            result.creditsUsed = serverBudget.creditsUsed;
            result.maxCredits = serverBudget.maxCredits;
            result.creditExtensionsGranted = serverBudget.extensionsGranted;
            if (typeof serverBudget.baseCredits === 'number') result.baseCredits = serverBudget.baseCredits;
        }
        return result;
    };

    // Best-effort run close: called on EVERY exit with an active run.
    // Accepted finishes send status 'completed' + terminationReason
    // 'agent_finish' — the API flips the row to 'completed' there (the
    // /step route only heartbeats; it never completes the row, because
    // the local finish gate may reject an API-proposed finish and keep
    // stepping). Every other exit sends an abnormal terminationReason
    // so the row expires immediately instead of waiting up to 30
    // minutes for the janitor. The janitor remains the fallback
    // (refund happens there, not here). With deferClose the caller owns
    // the close (it keeps the run open for verification).
    let resolvedScanMode: import('./agentScanProtocol').AgentScanMode | undefined;
    let deepModeFallbackNote: string | undefined;
    const closeRun = async (result: AgentScanResult): Promise<AgentScanResult> => {
        attachCredits(result);
        if (resolvedScanMode) result.scanMode = resolvedScanMode;
        if (deepModeFallbackNote) {
            result.summary = result.summary
                ? `${result.summary} ${deepModeFallbackNote}`
                : deepModeFallbackNote;
        }
        if (activeRunId && !options.deferClose) {
            const settlement = await closeAgentScanRun(client, activeRunId, result.status, result.terminationReason, options.signal);
            if (settlement) {
                result.creditsUsed = settlement.creditsUsed;
                result.creditsRefunded = settlement.creditsRefunded;
            }
        }
        return result;
    };

    try {
        const startBody = {
            ...(segment ? { segment: { groupId: segment.groupId, index: segment.index, total: segment.total } } : {}),
            ...(options.requestedMode ? { requestedMode: options.requestedMode } : {}),
        };
        const startRespRaw = await client.postJson<AgentScanStartResponse>('/agent/scan/start', startBody, options.signal);
        const startValidation = validateStartResponse(startRespRaw);
        if (!startValidation.ok) {
            return attachCredits({
                status: 'failed',
                findings: [],
                transcript: [],
                stepsUsed: 0,
                stepsGranted: AGENT_SCAN_DEFAULTS.initialSteps,
                extensionsGranted: 0,
                costSpentUsd: 0,
                terminationReason: 'api_error',
                error: `API returned an invalid start response: ${startValidation.error}`,
                investigationNotes: [],
                coverageGaps: [],
            });
        }
        const startResp = startValidation.value;
        activeRunId = startResp.runId;
        const harness: AgentHarnessSettings = clampHarnessSettings(startResp.harness);
        resolvedScanMode = harness.scanMode;

        const trace = new AgentTraceLogger(ctx.workspaceRoot, startResp.runId);
        trace.logRunStarted();

        const llmHealth = createLlmHealthMonitor();

        // Authoritative scan state — the single source of truth for phase,
        // budget, recovery, and lifecycle. Local counters below are kept in
        // sync with this state until they are fully replaced.
        const scanState = createScanRunState(startResp.runId, target, budget);
        scanState.budget.wallClockMs = wallClockMs;
        const qualityTracker = new QualityMetricsTracker();

        const transcript: AgentScanTranscriptStep[] = [];
        const investigationState = new InvestigationState(harness.fullReadWindow);
        if (segment) {
            investigationState.setScope(target.filePath, { start: segment.startLine, end: segment.endLine });
        }

        let isAssurance = harness.scanMode === 'assurance';
        let assuranceGrid: GridState | null = null;
        let assuranceScope: Set<string> | undefined;
        let assuranceRedteamDone = false;
        let assuranceRedteamRounds = 0;
        const assuranceWarnings: string[] = [];
        let doneRuleRejections = 0;
        let weakCellRejections = 0;
        let unreadRangeRejections = 0;

        if (isAssurance && !hasStructureSupport(target.language || target.filePath)) {
            isAssurance = false;
            resolvedScanMode = 'standard';
            deepModeFallbackNote = `Deep mode is not available for ${target.language || target.filePath} yet — ran a standard scan.`;
            assuranceWarnings.push(deepModeFallbackNote);
            console.log(`[Agent Scan Loop] Deep mode not available for ${target.language || target.filePath} — falling back to standard.`);
        }

        const runTestsRefusalTracker = createRunTestsRefusalTracker();
        const executeOpts: ExecuteActionOptions = {
            refusalTracker: runTestsRefusalTracker,
            ...(isAssurance && options.deepScanRunId ? { deepScanRunId: options.deepScanRunId } : {}),
        };

        if (isAssurance) {
            try {
                const inventory = await buildFileInventory(ctx.workspaceRoot, target.filePath, target.fileContent);
                const planBody = {
                    runId: startResp.runId,
                    target: { filePath: target.filePath, language: target.language, fileContent: target.fileContent, ...(segment ? { segment: { startLine: segment.startLine, endLine: segment.endLine } } : {}) },
                    inventory,
                    architectureContext: target.architectureContext,
                };
                const planResp = await client.postJson<{ cells: unknown[]; scenarios: unknown[]; costUsd?: number; warnings?: string[] }>('/agent/scan/assurance/plan', planBody, options.signal);
                if (typeof planResp.costUsd === 'number') costSpentUsd += planResp.costUsd;
                assuranceGrid = new GridState(planResp.cells ?? [], planResp.scenarios ?? [], inventory);
                for (const w of planResp.warnings ?? []) assuranceGrid.addWarning(String(w));
                if (segment) assuranceScope = assuranceGrid.scopeForRange({ startLine: segment.startLine, endLine: segment.endLine });
                console.log(`[Agent Scan Loop] Assurance plan: ${assuranceGrid.size} cells, ${assuranceGrid.scenarios.length} scenarios`);
            } catch (planErr: any) {
                const msg = planErr?.message || String(planErr);
                const warning = `Assurance plan failed: ${msg}`;
                assuranceWarnings.push(warning);
                console.warn(`[Agent Scan Loop] ${warning} — continuing in standard behaviour.`);
            }
        }
        // Pre-compute function boundaries for chunk alignment, profile
        // selection (types-only detection) and the split-file function map.
        let functionBoundaries: { name: string; startLine: number; endLine: number }[] | undefined;
        try {
            const fb = await extractFunctionBoundaries(target.fileContent, target.filePath);
            if (fb) functionBoundaries = fb;
        } catch { /* best-effort */ }
        const functionMap = segment ? buildFunctionMap(functionBoundaries) : undefined;
        // Select a target-specific investigation profile to set the required
        // checklist steps. This prevents the agent from wasting steps on
        // irrelevant tools and ensures
        // required steps for the target type are not skipped.
        const profile = selectInvestigationProfile({
            filePath: target.filePath,
            architectureContext: (target as any).architectureContext,
            endpointContext: (target as any).endpointContext,
            role: options.role ?? extractRoleFromArchitectureContext(target.architectureContext, target.filePath),
            fileContent: target.fileContent,
            functionBoundaries,
        });
        investigationState.setRequiredSteps(profile.requiredSteps);
        scanState.profileId = profile.name;

        // Implementation resolution: if the target file looks like a
        // contract-only file (interface, type declaration, abstract class),
        // resolve the actual implementation so the investigation can follow
        // the real code, not just signatures.
        let implementationResolution: string | null = null;
        try {
            const fs = require('fs');
            const absPath = require('path').resolve(ctx.workspaceRoot, target.filePath);
            const content = fs.existsSync(absPath) ? fs.readFileSync(absPath, 'utf8') : '';
            if (content && looksLikeContractOnly(content)) {
                const symbol = target.filePath.replace(/\.ts$/, '').replace(/.*\//, '');
                const resolution = await resolveImplementation(
                    ctx.workspaceRoot, target.filePath, symbol,
                );
                if (!resolution.unresolved && resolution.implementationLocations.length > 0) {
                    implementationResolution = formatImplementationResolution(resolution);
                    (target as any).implementationHint = implementationResolution;
                }
            }
        } catch { /* best-effort */ }

        // Control plane infrastructure — evidence ledger, work items, handler
        // inventory, candidate store, and scheduler work together to ensure
        // the investigation is complete before finish is accepted.
        const evidenceLedger = new EvidenceLedger();
        evidenceLedger.addRequirements(profile.requirements);
        const workItemQueue = new WorkItemQueue();
        // Note: profile requirements are tracked by the evidence ledger and
        // checklist, not as work items. Work items are for architecture-risk
        // tasks, handler reviews, and implementation reviews — structured
        // work that the scheduler can prioritize and attempt-count.
        const handlerInventory = new HandlerInventory();
        const candidateStore = new CandidateStore();
        // Convert architecture risks relevant to this target into tracked
        // investigation tasks. Unresolved tasks will appear as coverage gaps.
        const archTasks = createInvestigationTasksFromRisks(
            (target as any).architectureContext, target.filePath,
        );
        investigationState.addInvestigationTasks(archTasks);
        // Create work items for architecture-risk tasks so the scheduler
        // can prioritize them and suggest deterministic actions.
        for (const task of archTasks) {
            const requirements = [];
            if (task.requiredProofDimensions?.includes('source') || task.requiredProofDimensions?.includes('reachability')) {
                requirements.push({
                    id: `${task.id}-req-source`,
                    description: 'Trace the code path from input to the sensitive operation',
                    acceptedKinds: ['source-range', 'cross-file-flow'] as any,
                    targetFiles: task.targetFiles,
                    requiredTools: ['read_file', 'trace_flow_cross_file', 'trace_flow'] as any,
                    minimumCount: 1,
                });
            }
            if (task.requiredProofDimensions?.includes('control')) {
                requirements.push({
                    id: `${task.id}-req-control`,
                    description: 'Determine whether the control is present, bypassed, or missing',
                    acceptedKinds: ['guard-result', 'policy-result', 'config-result'] as any,
                    targetFiles: task.targetFiles,
                    requiredTools: ['check_guard', 'check_policy', 'read_config'] as any,
                    minimumCount: 1,
                    acceptsNegative: true,
                });
            }
            if (task.requiredProofDimensions?.includes('threat-model')) {
                requirements.push({
                    id: `${task.id}-req-threat-model`,
                    description: 'Establish the threat model (is the attacker in scope?)',
                    acceptedKinds: ['threat-model-result', 'config-result', 'source-range'] as any,
                    targetFiles: task.targetFiles,
                    requiredTools: ['read_config', 'read_file', 'search_code'] as any,
                    minimumCount: 1,
                    acceptsNegative: true,
                });
            }
            if (task.requiredProofDimensions?.includes('impact')) {
                requirements.push({
                    id: `${task.id}-req-impact`,
                    description: 'Verify the impact: trace to the actual sensitive sink and confirm reachability',
                    acceptedKinds: ['cross-file-flow', 'capability-result', 'source-range'] as any,
                    targetFiles: task.targetFiles,
                    requiredTools: ['trace_flow_cross_file', 'trace_flow'] as any,
                    minimumCount: 1,
                });
            }
            if (task.requiredProofDimensions?.includes('verification')) {
                requirements.push({
                    id: `${task.id}-req-verification`,
                    description: 'Verify the vulnerability with a test or exploit proof',
                    acceptedKinds: ['test-location', 'test-result', 'proof-result'] as any,
                    targetFiles: task.targetFiles,
                    requiredTools: ['run_tests'] as any,
                    minimumCount: 1,
                    acceptsNegative: true,
                });
            }
            if (requirements.length === 0) {
                requirements.push({
                    id: `${task.id}-req-0`,
                    description: task.requiredEvidence[0] || 'Investigate the risk',
                    acceptedKinds: ['source-range', 'cross-file-flow', 'policy-result'] as any,
                    minimumCount: 1,
                });
            }
            workItemQueue.add(createArchitectureRiskWorkItem(
                task.claim,
                task.targetFiles,
                requirements,
            ));
        }
        const readFiles = new Set<string>();
        const readFileCounts = new Map<string, number>();
        let segmentReadCount = 0;
        const targetPathNorm = target.filePath.replace(/\\/g, '/').toLowerCase();
        const isTargetPath = (p: string | undefined): boolean => {
            if (!p) return false;
            const n = String(p).replace(/\\/g, '/').toLowerCase();
            return n === targetPathNorm || n.endsWith(`/${targetPathNorm}`);
        };
        const handlersInScope = () => segment
            ? handlerInventory.getAll().filter(h =>
                !isTargetPath(h.filePath) || (h.range.end >= segment.startLine && h.range.start <= segment.endLine))
            : handlerInventory.getAll();
        const sameFile = (a: string, b: string): boolean => {
            const na = a.replace(/\\/g, '/').toLowerCase();
            const nb = b.replace(/\\/g, '/').toLowerCase();
            return na === nb || na.endsWith(`/${nb}`) || nb.endsWith(`/${na}`);
        };
        const evidenceMode = harness.gateMode === 'evidence';
        const coverageReReads = harness.reReadPolicy === 'coverage';
        const promptShown = promptShownRange(
            target.fileContent,
            segment ? { startLine: segment.startLine, endLine: segment.endLine } : undefined,
        );
        const targetTotalLines = typeof target.fileContent === 'string' ? target.fileContent.split('\n').length : 0;
        const evidenceTargetRange: LineRange = segment
            ? { start: segment.startLine, end: Math.max(segment.startLine, Math.min(segment.endLine, targetTotalLines || segment.endLine)) }
            : { start: 1, end: Math.max(1, targetTotalLines) };
        const deliveredReads: Array<{ path: string; range: LineRange; step: number }> = [];
        const logDeliveredRead = (path: string, start: number, end: number): void => {
            if (start > 0 && end >= start) deliveredReads.push({ path: String(path), range: { start, end }, step: stepsTaken });
        };
        const deliveredReadsFor = (path: string): DeliveredRead[] => {
            const reads: DeliveredRead[] = deliveredReads
                .filter(d => sameFile(d.path, path))
                .map(d => ({ range: { ...d.range }, step: d.step }));
            if (promptShown && isTargetPath(path)) reads.unshift({ range: { ...promptShown }, step: null });
            return reads;
        };
        const targetDeliveredRanges = (): LineRange[] => InvestigationState.mergeRanges([
            ...(investigationState.getCoverage(target.filePath)?.ranges ?? []).map(r => ({ ...r })),
            ...deliveredReads.filter(d => isTargetPath(d.path)).map(d => ({ ...d.range })),
            ...(promptShown ? [{ ...promptShown }] : []),
        ]);
        let currentLeads: AgentLead[] = [];
        let openLeadsRejectedOnce = false;
        const openLeadGaps = (existingTitles: Set<string>, proposal?: Pick<AgentScanFinishAction, 'coverageGaps'>) =>
            unresolvedOpenLeads(currentLeads, proposal)
                .map(lead => leadCoverageGap(lead, target.filePath))
                .filter(gap => {
                    if (existingTitles.has(gap.title)) return false;
                    existingTitles.add(gap.title);
                    return true;
                });
        const withChecklist = (text: string): string => evidenceMode
            ? text
            : `${text}\n\n${investigationState.formatChecklistForPrompt()}`;
        function syncAllHandlersReviewed(): void {
            const scoped = handlersInScope();
            if (scoped.length === 0 || !scoped.every(h => h.reviewed)) return;
            if (!investigationState.getCompletedSteps().includes('all-handlers-reviewed' as any)) {
                investigationState.markAllHandlersReviewed();
            }
            evidenceLedger.markHandlersReviewed();
        }
        // Handler review tracking: a delivered read that covers a handler's
        // range marks that handler as reviewed.
        function markHandlersCoveredBy(filePath: string, start: number, end: number): void {
            if (handlerInventory.size() === 0) return;
            for (const handler of handlerInventory.getAll()) {
                if (handler.reviewed || !sameFile(handler.filePath, filePath)) continue;
                if (handler.range.start >= start && handler.range.end <= end) {
                    handlerInventory.markReviewed(handler.id);
                }
            }
            syncAllHandlersReviewed();
        }
        // Dynamic read cap based on file size (a part's line count for a
        // split file):
        //   < 200 lines  → 5 reads (small file, 5 chunks is enough)
        //   < 1000 lines  → 8 reads (medium file)
        //   < 5000 lines  → 12 reads (large file — use search_code/trace_flow, not brute reading)
        //   >= 5000 lines → 15 reads (very large — still capped; the agent must use
        //                  search_code and trace_flow for pattern discovery, not
        //                  read the entire file section by section)
        function readCapForLines(lines: number): number {
            if (lines < 200) return 5;
            if (lines < 1000) return 8;
            if (lines < 5000) return 12;
            return 15;
        }
        function maxReadsForFile(filePath: string): number {
            if (segment && isTargetPath(filePath)) {
                return readCapForLines(segment.endLine - segment.startLine + 1);
            }
            try {
                const fs = require('fs');
                const abs = require('path').resolve(ctx.workspaceRoot, filePath);
                const stat = fs.statSync(abs);
                if (stat.size > 200_000) return 15;
                const content = fs.readFileSync(abs, 'utf8');
                return readCapForLines(content.split('\n').length);
            } catch {
                return 8;
            }
        }

        // Feed an EXECUTED action into the control plane: credit matching
        // work items and record ledger evidence so requirements actually
        // advance. Used for both model actions and deterministic-recovery
        // executions — before recovery was wired in, scheduler-proposed
        // actions executed without recording evidence, so the scheduler
        // (a pure function of unchanged state) re-proposed the identical
        // action until the run died on duplicate-recovery rejections.
        // The ledger's content fingerprint dedups identical model/recovery
        // evidence, so no double-counting occurs; work-item evidence ids
        // carry a `:recovery` marker for traceability.
        function recordActionEvidence(executedAction: AgentScanAction, stepIndex: number, source: 'model' | 'recovery'): void {
            const actionFile = String((executedAction as any).filePath || (executedAction as any).path || target.filePath);
            const actionFileNorm = actionFile.replace(/\\/g, '/').toLowerCase();
            const evidenceKindMap: Record<string, string> = {
                read_file: 'source-range',
                search_code: 'symbol-reference',
                trace_flow: 'cross-file-flow',
                trace_flow_cross_file: 'cross-file-flow',
                check_guard: 'guard-result',
                check_policy: 'policy-result',
                run_tests: 'test-result',
                read_config: 'config-result',
                call_graph: 'cross-file-flow',
            };

            if (workItemQueue.size() > 0) {
                const evidenceKind = evidenceKindMap[executedAction.type] || 'source-range';
                for (const item of workItemQueue.getExecutable()) {
                    const matchesFile = item.targetFiles.length === 0 ||
                        item.targetFiles.some(
                            f => f.replace(/\\/g, '/').toLowerCase() === actionFileNorm,
                        );
                    if (matchesFile) {
                        const evidenceId = source === 'recovery'
                            ? `${executedAction.type}:${actionFileNorm}:${stepIndex}:recovery`
                            : `${executedAction.type}:${actionFileNorm}:${stepIndex}`;
                        workItemQueue.addEvidence(item.id, evidenceId);
                        for (const req of item.requirements) {
                            if (!req.acceptedKinds.includes(evidenceKind as any)) continue;
                            if (req.targetFiles && req.targetFiles.length > 0) {
                                const reqMatches = req.targetFiles.some(
                                    f => f.replace(/\\/g, '/').toLowerCase() === actionFileNorm,
                                );
                                if (!reqMatches) continue;
                            }
                            if (req.requiredTools && req.requiredTools.length > 0) {
                                if (!req.requiredTools.includes(executedAction.type as any)) continue;
                            }
                            workItemQueue.addEvidenceForRequirement(item.id, req.id, evidenceId);
                        }
                        if (workItemQueue.isFullyResolved(item.id)) {
                            workItemQueue.resolve(item.id);
                        }
                    }
                }
            }

            const kind = evidenceKindMap[executedAction.type];
            if (kind) {
                evidenceLedger.recordEvidence({
                    kind: kind as any,
                    tool: executedAction.type as any,
                    filePath: actionFile,
                    range: executedAction.type === 'read_file'
                        ? { start: (executedAction as any).startLine || 1, end: (executedAction as any).endLine || 1 }
                        : undefined,
                    symbol: (executedAction as any).symbol || (executedAction as any).pattern || undefined,
                    outcome: 'positive',
                    transcriptStep: stepIndex,
                });
            }
        }
        // Track non-read tool calls to prevent the agent from looping on the
        // same search_code/trace_flow call repeatedly. Keyed by (type + args).
        const toolCallCounts = new Map<string, number>();
        const MAX_SAME_TOOL_CALL = 2;
        // Track normalized search patterns to detect equivalent searches
        // (same terms, different order) that the raw toolKey dedup misses.
        const searchedPatterns = new Set<string>();
        let equivalentSearchCount = 0;

        let consecutiveErrors = 0;
        let consecutiveBlockedReads = 0;
        let meaningfulProgressSinceRecovery = true;
        let aggressiveCompaction = false;
        let lastFinishAction: AgentScanFinishAction | null = null;
        let lastFinishReview: FindingAiReview = { status: 'unknown', reason: 'the server did not report whether the reviewer ran' };
        const withReview = (findings: any[]): any[] => findings.map(f => ({ ...f, aiReview: { ...lastFinishReview } }));
        let finalFinishRequested = false;
        let lastFinishRejectionReasons: string[] = [];
        const finishLoop = newFinishLoopTracker();
        const attemptedRecoveryFingerprints = new Set<string>();
        const RECOVERY_FAILURE_LIMIT = 3;

        // Coverage-gap snapshot for abnormal terminations — documents what
        // the investigation did NOT get to, so "no findings" is never read
        // as "clean" after a cut-short run.
        const buildCoverageGaps = () => {
            const incompleteSteps = evidenceMode ? [] : investigationState.getIncompleteSteps();
            const noStructure = !hasStructureSupport(target.language || target.filePath);
            const autoGaps = incompleteSteps.map(step => ({
                title: `Investigation step not completed: ${step}`,
                detail: `The agent was terminated after repeated blocked reads without completing this required investigation step: ${step}. The investigation was incomplete and vulnerabilities may have been missed.`,
                file: target.filePath,
                requiredEvidence: [`Complete the ${step} step before concluding no vulnerabilities exist`],
                suggestedNextAction: step === 'config-inspection' ? 'read_config'
                    : step === 'policy-check' ? (noStructure ? 'search_code' : 'check_policy')
                    : step === 'cross-file-flow' ? (noStructure ? 'search_code' : 'trace_flow_cross_file')
                    : step === 'auth-symbol-search' ? 'search_code'
                    : 'continue investigation',
                priority: 'high' as const,
            }));
            const unresolvedTasks = investigationState.getUnresolvedTasks();
            const taskGaps = unresolvedTasks.map(task => ({
                title: `Architecture risk unresolved: ${task.claim}`,
                detail: `This architecture-risk investigation task was not resolved: ${task.claim}. Required evidence: ${task.requiredEvidence.join('; ')}.`,
                file: task.targetFiles[0] || target.filePath,
                requiredEvidence: task.requiredEvidence,
                suggestedNextAction: task.requiredTools[0] || 'continue investigation',
                priority: 'high' as const,
            }));
            const uncoveredRanges = evidenceMode
                ? (target.fileContent ? uncoveredWithin(evidenceTargetRange, targetDeliveredRanges()) : [])
                : investigationState.getUncoveredRanges(target.filePath);
            const rangeGaps = uncoveredRanges.map(r => ({
                title: `Unread range: lines ${r.start}-${r.end} of ${target.filePath}`,
                detail: `This range was never read during the investigation. Vulnerabilities in this range were not checked.`,
                file: target.filePath,
                requiredEvidence: [`Read lines ${r.start}-${r.end} and analyze for vulnerabilities`],
                suggestedNextAction: 'read_file',
                priority: 'high' as const,
            }));
            const leadGaps = evidenceMode ? openLeadGaps(new Set()) : [];
            return [...autoGaps, ...taskGaps, ...rangeGaps, ...leadGaps];
        };

        // Salvage for hard terminations (wall clock / cost cap / step
        // budget). These exits used to discard the entire investigation —
        // findings deleted, 0 delivered — because they never ran the
        // finish gate's forced-incomplete acceptance. When the model has
        // proposed a finish at any point (even a rejected one), surface
        // its findings; convert unproven candidates into investigation
        // notes; record what was never covered. With no finish and no
        // candidates, any run that got at least one step back still returns
        // an incomplete result (recent reasoning as notes, unread ranges as
        // gaps, the ranges read in the summary). Returns null only when no
        // step was delivered.
        const unreadTargetRanges = (): LineRange[] => {
            if (evidenceMode && target.fileContent) {
                return uncoveredWithin(evidenceTargetRange, targetDeliveredRanges());
            }
            if (investigationState.getCoverage(target.filePath)?.totalLines) {
                return investigationState.getUncoveredRanges(target.filePath);
            }
            const totalLines = (target.fileContent || '').split('\n').length;
            return segment
                ? [{ start: segment.startLine, end: segment.endLine }]
                : (target.fileContent ? [{ start: 1, end: totalLines }] : []);
        };

        const salvageWithoutFinish = async (terminationReason: string, summary: string, fallbackTermination: TerminationReason): Promise<AgentScanResult> => {
            const rationaleSteps = transcript.filter(t =>
                t.action.type !== 'system_event' && t.action.type !== 'finish' &&
                typeof (t.action as any).rationale === 'string' && (t.action as any).rationale.trim().length > 0,
            ).slice(-3);
            const investigationNotes: InvestigationNote[] = rationaleSteps.map(t => {
                const a = t.action as any;
                const line = a.type === 'read_file' && isTargetPath(a.path) && typeof a.startLine === 'number' ? a.startLine : undefined;
                return {
                    title: `Last reasoning before the run ended: ${describeAction(t.action)}`,
                    detail: String(a.rationale).trim(),
                    file: target.filePath,
                    line,
                    verificationLevel: 'logic-confirmed',
                    requiredEvidence: ['Re-run the scan to follow up on this line of investigation'],
                    priority: 'low',
                };
            });

            const nonRangeGaps = buildCoverageGaps().filter(g => !g.title.startsWith('Unread range:'));
            const rangeGaps = unreadTargetRanges().map(r => ({
                title: `Unread range: lines ${r.start}-${r.end} of ${target.filePath}`,
                detail: `This range was never read before the run ended (${terminationReason}). Vulnerabilities in this range were not checked.`,
                file: target.filePath,
                line: r.start,
                lineEnd: r.end,
                requiredEvidence: [`Read lines ${r.start}-${r.end} and analyze for vulnerabilities`],
                suggestedNextAction: 'read_file',
                priority: rangeHasHighPriorityCode(target.fileContent, r) ? 'high' as const : 'medium' as const,
            }));
            const coverageGaps = [...nonRangeGaps, ...rangeGaps];

            const readRanges = investigationState.getCoverage(target.filePath)?.ranges ?? [];
            const partText = segment ? ` (part ${segment.index} of ${segment.total}, lines ${segment.startLine}–${segment.endLine})` : '';
            const salvageSummary = `${summary} The agent did not produce a finish; partial result from ${stepsDelivered} step(s). Lines read in ${target.filePath}${partText}: ${readRanges.length > 0 ? formatLineRanges(readRanges) : 'none'}.`;
            console.warn(`[Agent Scan Loop] ${terminationReason}: no finish produced — returning partial result with ${investigationNotes.length} note(s) and ${coverageGaps.length} gap(s).`);
            const covSummary = investigationState.getCoverageSummary(target.filePath);
            qualityTracker.recordCoverage(covSummary.totalLines, covSummary.coveredLines, covSummary.uncoveredRangeCount, covSummary.largestUncoveredRange);
            qualityTracker.recordBudget(stepsTaken, stepsGranted, extensionsGranted, costSpentUsd, budget.costCapUsd, wallClockMs, Date.now() - startTime);
            trace.logRunCompleted('incomplete');
            return closeRun({
                status: 'incomplete',
                findings: [],
                investigationNotes,
                coverageGaps,
                transcript,
                stepsUsed: stepsTaken,
                stepsGranted,
                extensionsGranted,
                costSpentUsd,
                terminationReason: fallbackTermination,
                summary: salvageSummary,
                qualityMetrics: qualityTracker.getMetrics(),
            });
        };

        const salvageHardTermination = async (terminationReason: string, summary: string, fallbackTermination: TerminationReason): Promise<AgentScanResult | null> => {
            const activeCandidates = candidateStore.getActive().filter(c =>
                c.status === 'discovered' || c.status === 'investigating' || c.status === 'supported');
            if (!lastFinishAction && activeCandidates.length === 0) {
                if (stepsDelivered === 0) return null;
                return salvageWithoutFinish(terminationReason, summary, fallbackTermination);
            }

            const finish = lastFinishAction;
            const scoped = partitionSegmentFindings(finish ? withReview(sanitizeFindings(finish.findings)) : [], segment, target.filePath);
            const findings = scoped.inRange;
            const investigationNotes = [...(finish?.investigationNotes ?? []), ...scoped.notes];
            for (const candidate of activeCandidates) {
                if (candidateIsReported(candidate, findings)) continue;
                const missingDims = candidate.requiredProofDimensions?.filter(d =>
                    !candidate.satisfiedDimensions?.includes(d),
                ) || [];
                investigationNotes.push({
                    title: candidate.claim,
                    detail: `Candidate was not fully verified before the run ended (${terminationReason}). Status: ${candidate.status}. Missing proof dimensions: ${missingDims.join(', ') || 'none'}. Evidence refs: ${candidate.evidenceRefs.length}.`,
                    file: candidate.locations[0]?.filePath || target.filePath,
                    line: candidate.locations[0]?.line,
                    verificationLevel: 'logic-confirmed' as any,
                    rootCauseId: candidate.rootCauseId,
                    requiredEvidence: missingDims.map(d => `Satisfy the ${d} proof dimension`),
                    priority: candidate.severity === 'critical' || candidate.severity === 'high' ? 'high' : 'medium',
                });
                candidateStore.setUnproven(candidate.id, `Converted to note: missing proof dimensions ${missingDims.join(', ')}`);
            }

            const coverageGaps = [...(finish?.coverageGaps ?? []), ...buildCoverageGaps()];
            if (finish && lastFinishRejectionReasons.length > 0) {
                coverageGaps.push({
                    title: 'Finish was salvaged after local gate rejection',
                    detail: `Local finish gate still flagged: ${lastFinishRejectionReasons.join('; ')}`,
                    requiredEvidence: [],
                    suggestedNextAction: 'Re-run a scan to cover the flagged gaps.',
                    priority: 'medium' as any,
                });
            }

            terminateScan(scanState, 'forced_incomplete', summary);
            qualityTracker.recordForcedTermination('forced_incomplete');
            const salvageSummary = `${summary} Investigation salvaged: ${findings.length} finding(s) and ${investigationNotes.length} note(s) recovered from the terminated run.`;
            console.warn(`[Agent Scan Loop] ${terminationReason}: salvaging investigation — ${findings.length} finding(s), ${investigationNotes.length} note(s).`);
            trace.logRunCompleted('completed');
            return closeRun({
                status: 'completed',
                findings,
                investigationNotes,
                coverageGaps,
                transcript,
                stepsUsed: stepsTaken,
                stepsGranted,
                extensionsGranted,
                costSpentUsd,
                terminationReason: 'forced_incomplete',
                summary: salvageSummary,
                qualityMetrics: qualityTracker.getMetrics(),
            });
        };

        type RedteamRoundResult = {
            ran: boolean;
            hasNewHighRisk: boolean;
            addedCount: number;
            justification?: string;
            stopReason?: 'budget' | 'round-limit';
        };

        async function executeRedteamRound(finishAction: AgentScanFinishAction): Promise<RedteamRoundResult> {
            const rtBudgetFraction = Math.max(
                assuranceRedteamRounds === 0
                    ? redteamBudgetFraction({
                        costSpentUsd,
                        costCapUsd: budget.costCapUsd,
                        creditsUsed: serverBudget?.creditsUsed,
                        maxCredits: serverBudget?.maxCredits,
                    })
                    : (budget.costCapUsd > 0 ? costSpentUsd / budget.costCapUsd : 0),
                wallClockMs > 0 ? (Date.now() - startTime) / wallClockMs : 0,
            );
            const rtDecision = shouldRunRedteam({
                hasGrid: !!assuranceGrid,
                redteamDone: assuranceRedteamDone,
                rounds: assuranceRedteamRounds,
                maxRounds: 4,
                budgetFraction: rtBudgetFraction,
            });
            if (!rtDecision.run || !assuranceGrid) {
                if (rtDecision.stopReason && assuranceGrid) {
                    assuranceRedteamDone = true;
                    assuranceGrid.redteamStopReason = rtDecision.stopReason;
                    console.log(`[Agent Scan Loop] Red team skipped: ${rtDecision.stopReason} (${Math.round(rtBudgetFraction * 100)}% used).`);
                }
                return { ran: false, hasNewHighRisk: false, addedCount: 0, stopReason: rtDecision.stopReason };
            }
            const round = assuranceRedteamRounds + 1;
            try {
                const readRanges = targetDeliveredRanges().map(r => ({ startLine: r.start, endLine: r.end }));
                const rtBody = {
                    runId: startResp.runId,
                    target: { filePath: target.filePath, language: target.language, fileContent: target.fileContent },
                    inventory: assuranceGrid.inventory ?? {},
                    cells: assuranceGrid.cells,
                    scenarios: assuranceGrid.scenarios,
                    notes: (finishAction.investigationNotes ?? []).map(n => ({ title: n.title, line: n.line, detail: n.detail })),
                    findings: (finishAction.findings ?? []).map(f => ({ type: f.type, line: f.line, title: f.why?.slice(0, 120) })),
                    readRanges,
                    round,
                };
                const rtResp = await client.postJson<{ newCells?: unknown[]; newScenarios?: unknown[]; nothingMissed?: boolean; justification?: string; costUsd?: number }>('/agent/scan/assurance/redteam', rtBody, options.signal);
                if (typeof rtResp.costUsd === 'number') costSpentUsd += rtResp.costUsd;
                assuranceRedteamRounds = round;
                assuranceGrid.redteamRounds = round;
                const addedCells = assuranceGrid.addCells(rtResp.newCells ?? []);
                assuranceGrid.addScenarios(rtResp.newScenarios ?? []);
                const hasNewHighRisk = addedCells.some(id => {
                    const c = assuranceGrid!.getCell(id);
                    return c !== undefined && c.risk >= 4;
                });
                if (hasNewHighRisk && round < 4) {
                    console.log(`[Agent Scan Loop] Red team round ${round}: added ${addedCells.length} cell(s) with high-risk gaps — reopening investigation.`);
                    return { ran: true, hasNewHighRisk: true, addedCount: addedCells.length, justification: rtResp.justification };
                }
                assuranceRedteamDone = true;
                if (!hasNewHighRisk) {
                    assuranceGrid.redteamStopReason = 'no-new-high-risk-gaps';
                    console.log(`[Agent Scan Loop] Red team round ${round}: no new high-risk gaps. ${rtResp.justification ?? ''}`);
                } else {
                    assuranceGrid.redteamStopReason = 'round-limit';
                    console.log(`[Agent Scan Loop] Red team round ${round}: ${addedCells.length} new cell(s) (max rounds reached). ${rtResp.justification ?? ''}`);
                }
                return { ran: true, hasNewHighRisk, addedCount: addedCells.length, justification: rtResp.justification };
            } catch (rtErr: any) {
                const msg = rtErr?.message || String(rtErr);
                assuranceRedteamDone = true;
                assuranceGrid.addWarning(`Red team round ${round} failed: ${msg}`);
                console.warn(`[Agent Scan Loop] Red team round ${round} failed: ${msg} — continuing without it.`);
                return { ran: false, hasNewHighRisk: false, addedCount: 0 };
            }
        }

        while (true) {
            // Wall clock check
            if (Date.now() - startTime > wallClockMs) {
                terminateScan(scanState, 'wall_clock', `Wall clock limit (${wallClockMs}ms) exceeded.`);
                const salvaged = await salvageHardTermination('wall_clock', `Wall clock limit (${wallClockMs}ms) exceeded.`, 'wall_clock');
                if (salvaged) return salvaged;
                return closeRun({
                    status: 'incomplete',
                    findings: [],
                    transcript,
                    stepsUsed: stepsTaken,
                    stepsGranted,
                    extensionsGranted,
                    costSpentUsd,
                    terminationReason: 'wall_clock',
                    summary: `Wall clock limit (${wallClockMs}ms) exceeded.`,
                    investigationNotes: [],
                    coverageGaps: [],
                });
            }

            // Abort check
            if (options.signal?.aborted) {
                terminateScan(scanState, 'cancelled', 'Cancelled by user.');
                return closeRun({
                    status: 'cancelled',
                    findings: [],
                    transcript,
                    stepsUsed: stepsTaken,
                    stepsGranted,
                    extensionsGranted,
                    costSpentUsd,
                    terminationReason: 'cancelled',
                    summary: 'Cancelled by user.',
                    investigationNotes: [],
                    coverageGaps: [],
                });
            }

            // Build action constraint for blocked-read recovery.
            //   0-1 blocked reads: normal (no constraint)
            //   2+ blocked reads: recovery mode — if the scheduler has a
            //     deterministic action, require it; otherwise forbid
            //     read_file entirely and require an analysis tool. The
            //     constraint keeps being sent while blocked reads continue,
            //     so the model always has guidance while the MCP's own
            //     deterministic recovery (3+ blocked) executes.
            let actionConstraint: AgentActionConstraint | undefined;
            if (consecutiveBlockedReads >= 2) {
                const schedDecision = schedulerDecision({
                    state: scanState,
                    evidence: evidenceLedger,
                    workItems: workItemQueue,
                    handlers: handlerInventory,
                    candidates: candidateStore,
                    investigation: investigationState,
                    target,
                    functionBoundaries,
                });
                if (schedDecision.action) {
                    actionConstraint = {
                        mode: 'recovery',
                        requiredAction: schedDecision.action.type as any,
                        reason: `You have been blocked by duplicate/overlapping reads. Next required action: ${schedDecision.action.type}. ${schedDecision.reason}`,
                    };
                } else {
                    const recoveryAction = investigationState.getRecommendedRecoveryAction(target.language);
                    actionConstraint = {
                        mode: 'recovery',
                        forbiddenActions: ['read_file'],
                        requiredAction: recoveryAction as any || undefined,
                        reason: 'You have been blocked by duplicate/overlapping reads and no unread ranges remain. Switch to an analysis tool.',
                    };
                }
            }

            const compactedTranscript = aggressiveCompaction
                ? compactTranscriptAggressive(transcript)
                : compactTranscript(transcript);
            const stepReq: AgentScanStepRequest = {
                runId: startResp.runId,
                target: segment ? { ...target, segment: { ...segment }, functionMap } : target,
                transcript: compactedTranscript,
                budget: {
                    stepsRemaining: budget.stepsRemaining,
                    costSpentUsd,
                    costCapUsd: budget.costCapUsd,
                    stepsGranted,
                    hardMaxSteps: budget.hardMaxSteps,
                    extensionsGranted,
                },
                clientCapabilities: defaultClientCapabilities(),
                investigationProgress: {
                    completedSteps: investigationState.getCompletedSteps(),
                    incompleteSteps: investigationState.getIncompleteSteps(),
                    consecutiveBlockedReads,
                    meaningfulProgressSinceLastExtension,
                },
                actionConstraint,
                harness,
                ...(evidenceMode && transcript.length === 0 ? { suggestedChecks: suggestedChecks(profile) } : {}),
                ...(assuranceGrid ? { assurance: assuranceGrid.stepView(assuranceScope) } : {}),
            };

            // Spiral-capture instrument: when a blocked-read streak forms,
            // persist the byte-exact outgoing step request so the failing
            // prompt can be replayed later (cross-hour, cross-model) to
            // attribute the failure to the serving provider vs the payload.
            // Diagnostic only — capture failures never affect the scan.
            if (consecutiveBlockedReads >= 3) {
                try {
                    const fs = require('fs');
                    const path = require('path');
                    const capturePath = path.join(ctx.workspaceRoot, '.securecode', 'spiral-capture.json');
                    fs.writeFileSync(capturePath, JSON.stringify({
                        capturedAt: new Date().toISOString(),
                        stepIndex: stepsTaken + 1,
                        consecutiveBlockedReads,
                        stepReq,
                    }, null, 1));
                    console.log(`[Agent Scan Loop] Spiral state captured to ${capturePath} (streak: ${consecutiveBlockedReads})`);
                } catch (capErr: any) {
                    console.warn(`[Agent Scan Loop] Spiral capture failed (non-fatal): ${capErr?.message || capErr}`);
                }
            }

            let stepResp: AgentScanStepResponse;
            try {
                const stepRespRaw = await postStepWithLeaseRetry(client, stepReq, options.signal, stepsTaken + 1);
                const stepValidation = validateStepResponse(stepRespRaw);
                if (!stepValidation.ok) {
                    // Wire-level malformed response. Don't execute the
                    // potentially-dangerous `next` action; treat it as a
                    // controlled error so the agent can retry against a
                    // well-formed response on the next call.
                    const vErr = stepValidation.error;
                    console.warn(`[Agent Scan Loop] Step ${stepsTaken + 1} returned a malformed response: ${vErr}`);
                    consecutiveErrors++;
                    stepsTaken++;
                    budget.stepsRemaining--;
                    const errMsg = `API returned a malformed step response: ${vErr}`;
                    transcript.push({
                        action: {
                            type: 'system_event',
                            eventType: 'error',
                            message: errMsg,
                        } as any,
                        observation: errMsg,
                    });
                    if (consecutiveErrors >= 3 || budget.stepsRemaining <= 0) {
                        return closeRun({
                            status: 'incomplete',
                            findings: [],
                            transcript,
                            stepsUsed: stepsTaken,
                            stepsGranted,
                            extensionsGranted,
                            costSpentUsd,
                            terminationReason: 'api_error',
                            summary: `Step budget exhausted after ${consecutiveErrors} consecutive malformed API responses. Last error: ${vErr}`,
                            investigationNotes: [],
                            coverageGaps: [],
                        });
                    }
                    continue;
                }
                stepResp = stepValidation.value;
            } catch (stepErr: any) {
                const errMsg = stepErr?.message || String(stepErr);
                const apiCode = (stepErr as any)?.apiCode || '';

                // Detect API server restart — the run was lost. Don't waste
                // 3 retry steps on a dead run; return immediately.
                if (apiCode === 'AGENT_RUN_NOT_FOUND' || /AGENT_RUN_NOT_FOUND|Invalid or expired agent run/i.test(errMsg)) {
                    if (lastFinishAction) {
                        console.warn('[Agent Scan Loop] Agent run already terminated after a delivered finish — surfacing the finish findings.');
                        const finish = lastFinishAction;
                        const coverageGaps = [...(finish.coverageGaps ?? [])];
                        const scopedFinish = partitionSegmentFindings(withReview(sanitizeFindings(finish.findings)), segment, target.filePath);
                        if (lastFinishRejectionReasons.length > 0) {
                            coverageGaps.push({
                                title: 'Finish accepted by the server despite local gate concerns',
                                detail: `Local finish gate still flagged: ${lastFinishRejectionReasons.join('; ')}`,
                                requiredEvidence: [],
                                suggestedNextAction: 'Re-run a scan to cover the flagged gaps.',
                                priority: 'medium',
                            });
                        }
                        return closeRun({
                            status: 'completed',
                            findings: scopedFinish.inRange,
                            investigationNotes: [...(finish.investigationNotes ?? []), ...scopedFinish.notes],
                            coverageGaps,
                            transcript,
                            stepsUsed: stepsTaken,
                            stepsGranted,
                            extensionsGranted,
                            costSpentUsd,
                            terminationReason: 'agent_finish',
                            summary: finish.summary,
                        });
                    }
                    console.warn(`[Agent Scan Loop] Agent run expired (API server restarted?). Stopping scan.`);
                    return closeRun({
                        status: 'failed',
                        findings: [],
                        transcript,
                        stepsUsed: stepsTaken,
                        stepsGranted,
                        extensionsGranted,
                        costSpentUsd,
                        terminationReason: 'api_restart',
                        error: 'API server restarted mid-scan — the run was lost. Please retry the scan.',
                        investigationNotes: [],
                        coverageGaps: [],
                    });
                }

                // Detect abort — the user cancelled. Don't treat as error.
                if (options.signal?.aborted || /aborted/i.test(errMsg)) {
                    return closeRun({
                        status: 'cancelled',
                        findings: [],
                        transcript,
                        stepsUsed: stepsTaken,
                        stepsGranted,
                        extensionsGranted,
                        costSpentUsd,
                        terminationReason: 'cancelled',
                        summary: 'Cancelled by user.',
                        investigationNotes: [],
                        coverageGaps: [],
                    });
                }

                // Detect timeout / network errors — retry once with aggressive compaction
                if (!aggressiveCompaction && /timeout|ETIMEDOUT|ESOCKETTIMEDOUT|socket hang up|ECONNRESET|fetch failed/i.test(errMsg)) {
                    console.warn(`[Agent Scan Loop] Step ${stepsTaken + 1} timeout/network error — retrying with aggressive compaction: ${errMsg}`);
                    aggressiveCompaction = true;
                    continue;
                }

                // The API rejected the action (malformed, missing field, etc).
                // Add a first-class system_event to the transcript so the LLM
                // sees the error on the next step and can correct itself.
                // Previously this piggybacked on `read_file('__ERROR__')`,
                // which the executor would have tried to open and failed.
                console.warn(`[Agent Scan Loop] Step ${stepsTaken + 1} error: ${errMsg}`);
                consecutiveErrors++;
                stepsTaken++;
                budget.stepsRemaining--;

                const errorMsg = `ERROR: Your previous action was rejected: ${errMsg}. Please try a DIFFERENT action with ALL required fields. Set unused fields to null.`;
                transcript.push({
                    action: {
                        type: 'system_event',
                        eventType: 'error',
                        message: errorMsg,
                    } as any,
                    observation: errorMsg,
                });

                if (consecutiveErrors >= 3 || budget.stepsRemaining <= 0) {
                    return closeRun({
                        status: 'incomplete',
                        findings: [],
                        transcript,
                        stepsUsed: stepsTaken,
                        stepsGranted,
                        extensionsGranted,
                        costSpentUsd,
                        terminationReason: 'api_error',
                        summary: `Step budget exhausted after ${consecutiveErrors} consecutive API errors. Last error: ${errMsg}`,
                        investigationNotes: [],
                        coverageGaps: [],
                    });
                }
                continue;
            }
            costSpentUsd += stepResp.costUsd || 0;
            if (stepResp.serverBudget && typeof stepResp.serverBudget.costSpentUsd === 'number' && typeof stepResp.serverBudget.costCapUsd === 'number') {
                serverBudget = stepResp.serverBudget;
                costSpentUsd = serverBudget.costSpentUsd;
                budget.costCapUsd = serverBudget.costCapUsd;
                scanState.budget.costCapUsd = serverBudget.costCapUsd;
            }
            scanState.budget.costSpentUsd = costSpentUsd;
            if (stepResp.next || stepResp.systemEvent) stepsDelivered++;
            landing = typeof stepResp.landing === 'boolean'
                ? stepResp.landing
                : isLandingBudget(serverBudget);
            consecutiveErrors = 0;
            llmHealth.recordStepTelemetry(!!stepResp.degraded || !!stepResp.fallbackFired);
            trace.logStepRequested(stepResp.model, stepResp.tokens, stepResp.costUsd, stepResp.latencyMs);

            if (stepResp.paidExtension) {
                const paid = stepResp.paidExtension;
                if (!stepResp.serverBudget && typeof paid.newCostCapUsd === 'number') {
                    budget.costCapUsd = paid.newCostCapUsd;
                    scanState.budget.costCapUsd = paid.newCostCapUsd;
                }
                console.log(`[Agent Scan Loop] Extended scan budget: +${paid.creditsDrawn} credits (${paid.creditsUsed}/${paid.maxCredits} used)`);
                meaningfulProgressSinceLastExtension = false;
                if (options.onProgress) {
                    options.onProgress(stepsTaken, stepsGranted, `Extended scan budget: +${paid.creditsDrawn} credits (${paid.creditsUsed}/${paid.maxCredits} used)`);
                }
            }

            // Transition from planning to surveying on first successful step
            if (scanState.phase === 'planning') {
                transitionScanPhase(scanState, 'surveying', 'first step received');
            }

            // Budget extension — the API may grant additional steps when the
            // agent demonstrates meaningful progress. Update our local tracking.
            if (stepResp.budgetExtension) {
                const ext = stepResp.budgetExtension;
                stepsGranted = ext.totalGranted;
                extensionsGranted = ext.granted > 0 ? extensionsGranted + 1 : extensionsGranted;
                budget.stepsRemaining = stepResp.stepsRemaining;
                budget.stepsGranted = ext.totalGranted;
                budget.extensionsGranted = extensionsGranted;
                scanState.budget.stepsGranted = ext.totalGranted;
                scanState.budget.extensionsGranted = extensionsGranted;
                scanState.budget.stepsRemaining = stepResp.stepsRemaining;
                meaningfulProgressSinceLastExtension = false;
                if (options.onProgress) {
                    options.onProgress(stepsTaken, ext.hardMaxSteps, `Budget extended +${ext.granted} steps (${ext.totalGranted}/${ext.hardMaxSteps}): ${ext.reason}`);
                }
            }

            // System event (e.g., critique from the senior reviewer) — append
            // to the transcript WITHOUT executing it, then continue the loop
            // so the next step's prompt sees the event and re-plans. This
            // replaces the previous `read_file('__CRITIQUE__')` pattern that
            // lost the critique content over the wire.
            if (stepResp.systemEvent) {
                const ev = stepResp.systemEvent;
                if (ev.eventType === 'critique') qualityTracker.recordCritique();
                if (ev.eventType === 'finish_gate') qualityTracker.recordFinishGate();
                transcript.push({
                    action: ev,
                    observation: ev.message,
                });
                stepsTaken++;
                budget.stepsRemaining = stepResp.stepsRemaining;
                if (options.onProgress) {
                    options.onProgress(stepsTaken, stepsGranted, `Step ${stepsTaken}: system_event(${ev.eventType})`);
                }
                // Re-loop: ask the API for the next action now that the
                // critique is in the transcript. The agent will see the
                // critique in the next step's prompt and either re-investigate
                // or call finish again with an updated selfCritique.
                continue;
            }

            // Null next = done (cost capped or steps exhausted)
            if (!stepResp.next) {
                if (stepResp.capReason) capReason = stepResp.capReason;
                const capped = stepResp.costCapped || !!stepResp.capReason;
                if (capped && !lastFinishAction && !finalFinishRequested && stepsTaken > 0 && !options.signal?.aborted) {
                    finalFinishRequested = true;
                    const note = 'BUDGET REACHED: no more budget can be added. Your next action must be finish with your findings so far; put unconfirmed suspicions in investigationNotes and unread areas in coverageGaps.';
                    transcript.push({
                        action: { type: 'system_event', eventType: 'finish_gate', message: note } as any,
                        observation: note,
                    });
                    if (options.onProgress) {
                        options.onProgress(stepsTaken, stepsGranted, 'Budget reached: asking the agent for its final report');
                    }
                    continue;
                }
                const costCapSummary = capReasonSummary(stepResp.capReason, serverBudget?.maxCredits ?? stepResp.paidExtension?.maxCredits)
                    ?? `Cost cap ($${budget.costCapUsd.toFixed(2)}) reached.`;
                const hardReason = capped ? (stepResp.capReason ?? 'cost_cap') : 'budget_exhausted';
                terminateScan(scanState, capped ? 'cost_cap' : 'budget_exhausted', capped
                    ? costCapSummary
                    : 'Agent completed without explicit finish.');
                const salvaged = await salvageHardTermination(
                    hardReason,
                    capped ? costCapSummary : 'Step budget exhausted.',
                    capped ? 'cost_cap' : 'budget_exhausted',
                );
                if (salvaged) return salvaged;
                const status: AgentScanRunStatus = capped
                    ? 'incomplete'
                    : (stepResp.degraded ? 'incomplete' : 'completed');
                trace.logRunCompleted(status);
                return closeRun({
                    status,
                    findings: [],
                    transcript,
                    stepsUsed: stepsTaken,
                    stepsGranted,
                    extensionsGranted,
                    costSpentUsd,
                    terminationReason: capped ? 'cost_cap' : 'budget_exhausted',
                    summary: capped
                        ? costCapSummary
                        : 'Agent completed without explicit finish.',
                    investigationNotes: [],
                    coverageGaps: [],
                });
            }

            const action: AgentScanAction = stepResp.next;
            if (Array.isArray((action as any).leads)) {
                currentLeads = ((action as any).leads as AgentLead[]).filter(l => !!l && typeof l === 'object');
            }
            llmHealth.recordModelAction(actionFingerprint(action));
            const healthTrip = llmHealth.evaluate();
            if (healthTrip.tripped) {
                // Degraded-model circuit breaker — the model is looping
                // (repeat bursts / alternation) or the provider reports a
                // sustained degraded streak. Continuing burns budget without
                // producing evidence; terminate with documented gaps instead.
                console.warn(`[Agent Scan Loop] LLM health trip (${healthTrip.signal}) at step ${stepsTaken + 1}: ${healthTrip.detail}`);
                terminateScan(scanState, 'llm_degraded', healthTrip.detail);
                qualityTracker.recordForcedTermination('llm_degraded');
                transcript.push({
                    action: {
                        type: 'system_event',
                        eventType: 'error',
                        message: `Scan terminated: the model server appears degraded (${healthTrip.detail})`,
                    } as any,
                    observation: healthTrip.detail,
                });
                trace.logRunCompleted('incomplete');
                const allGaps = buildCoverageGaps();
                const covSummary = investigationState.getCoverageSummary(target.filePath);
                qualityTracker.recordCoverage(covSummary.totalLines, covSummary.coveredLines, covSummary.uncoveredRangeCount, covSummary.largestUncoveredRange);
                qualityTracker.recordBudget(stepsTaken, stepsGranted, extensionsGranted, costSpentUsd, budget.costCapUsd, wallClockMs, Date.now() - startTime);
                return closeRun({
                    status: 'incomplete',
                    findings: [],
                    transcript,
                    stepsUsed: stepsTaken,
                    stepsGranted,
                    extensionsGranted,
                    costSpentUsd,
                    terminationReason: 'llm_degraded',
                    summary: `Model server degraded — ${healthTrip.detail} ${allGaps.length} coverage gaps identified. Retry the scan later; no credits are lost (the run is auto-refunded).`,
                    investigationNotes: [],
                    coverageGaps: allGaps,
                });
            }
            stepsTaken++;
            budget.stepsRemaining = stepResp.stepsRemaining;
            scanState.budget.stepsUsed = stepsTaken;
            scanState.budget.stepsRemaining = stepResp.stepsRemaining;
            trace.nextStep();
            trace.logActionSelected(action.type, stepResp.model, stepResp.degraded || stepResp.fallbackFired);

            // Progress callback
            if (options.onProgress) {
                const actionDesc = describeAction(action);
                options.onProgress(stepsTaken, stepsGranted, `Step ${stepsTaken}: ${actionDesc}`);
            }

            // Finish = done with findings
            if (action.type === 'finish') {
                scanState.finishAttempts++;
                qualityTracker.recordFinishAttempt();
                lastFinishAction = action;
                lastFinishReview = findingReviewFromStep(stepResp.review);
                lastFinishRejectionReasons = [];
                if (assuranceGrid && Array.isArray((action as any).cellUpdates)) {
                    assuranceGrid.applyCellUpdates((action as any).cellUpdates, targetDeliveredRanges(), assuranceScope);
                }
                const scopedFinish = partitionSegmentFindings(action.findings, segment, target.filePath);

                // Register candidates from findings — each finding becomes a
                // tracked candidate. If the candidate is new (discovered), the
                // finish gate will reject and the agent must gather evidence.
                // Findings outside a split file's part are not candidates:
                // they become notes for the part that owns them.
                for (const finding of scopedFinish.inRange) {
                    const rootCauseId = finding.rootCause?.rootCauseId || `${finding.type}:${finding.line}`;
                    const existing = candidateStore.getCandidatesByRootCause(rootCauseId);
                    if (existing.length === 0) {
                        const candidateId = candidateStore.register({
                            rootCauseId,
                            type: finding.type,
                            severity: finding.severity as any,
                            locations: [{ filePath: target.filePath, line: finding.line }],
                            claim: [
                                finding.why,
                                finding.capabilityBaseline?.role ? `Actor: ${finding.capabilityBaseline.role}.` : '',
                                finding.capabilityBaseline?.isEscalation ? 'Effect: gains a capability the actor did not have.' : '',
                            ].filter(Boolean).join(' '),
                            requiredEvidence: [
                                {
                                    id: `${rootCauseId}-flow`,
                                    description: 'Verify data flow to the vulnerable location',
                                    acceptedKinds: ['cross-file-flow'],
                                    targetFiles: [target.filePath],
                                    requiredTools: ['trace_flow_cross_file', 'trace_flow'],
                                    minimumCount: 1,
                                },
                                {
                                    id: `${rootCauseId}-guard`,
                                    description: 'Check for guards/controls on the vulnerable location',
                                    acceptedKinds: ['guard-result', 'policy-result'],
                                    targetFiles: [target.filePath],
                                    requiredTools: ['check_guard', 'check_policy'],
                                    minimumCount: 1,
                                },
                            ],
                        });
                        // Backfill evidence: scan the transcript for prior
                        // verification actions on this candidate's location.
                        // If the agent already ran trace_flow/check_guard on
                        // the file before calling finish, credit that evidence.
                        const targetFileNorm = target.filePath.replace(/\\/g, '/').toLowerCase();
                        const verificationActions = new Set([
                            'trace_flow', 'trace_flow_cross_file', 'check_guard', 'check_policy',
                        ]);
                        for (const step of transcript) {
                            if (verificationActions.has(step.action.type)) {
                                const stepFile = (step.action as any).filePath || (step.action as any).path || target.filePath;
                                const stepFileNorm = String(stepFile).replace(/\\/g, '/').toLowerCase();
                                if (stepFileNorm === targetFileNorm) {
                                    const cat = step.action.type === 'trace_flow' || step.action.type === 'trace_flow_cross_file' ? 'flow' as const
                                        : step.action.type === 'check_guard' ? 'guard' as const
                                        : step.action.type === 'check_policy' ? 'policy' as const
                                        : undefined;
                                    const dim = step.action.type === 'trace_flow' || step.action.type === 'trace_flow_cross_file' ? 'reachability' as const
                                        : step.action.type === 'check_guard' || step.action.type === 'check_policy' ? 'control' as const
                                        : undefined;
                                    candidateStore.addEvidence(candidateId, `backfill:${step.action.type}:${stepFileNorm}`, cat, dim);
                                }
                            }
                            if (step.action.type === 'read_file') {
                                const cand = candidateStore.get(candidateId);
                                if (cand) {
                                    const { vulnDelivered } = candidateLinesDelivered(cand, investigationState, target.filePath, targetDeliveredRanges());
                                    if (vulnDelivered) {
                                        candidateStore.addEvidence(candidateId, `backfill:source:${cand.locations[0]?.filePath ?? target.filePath}:${cand.locations[0]?.line}`, 'source', 'source');
                                    }
                                }
                            }
                            if (step.action.type === 'read_config') {
                                const stepFile = target.filePath;
                                const stepFileNorm = stepFile.replace(/\\/g, '/').toLowerCase();
                                candidateStore.addEvidence(candidateId, `backfill:config:${stepFileNorm}`, undefined, 'threat-model');
                            }
                        }
                    }
                }
                candidateStore.applyFlowEvidence(investigationState.getTracedFlowPaths(), investigationState.getGuardResults());
                if (candidateStore.allReadyForJuror()) {
                    investigationState.markCandidatesVerified();
                }

                if (isAssurance && assuranceGrid && scanState.finishAttempts === 1 && assuranceRedteamRounds === 0) {
                    const earlyRt = await executeRedteamRound(action);
                    if (earlyRt.ran && earlyRt.hasNewHighRisk) {
                        const rtNote = `RED TEAM ROUND 1: ${earlyRt.addedCount} new cell(s) added. ${earlyRt.justification ?? 'Continue investigating the new cells.'}`;
                        transcript.push({
                            action: { type: 'system_event', eventType: 'finish_gate', message: rtNote } as any,
                            observation: rtNote,
                        });
                        continue;
                    }
                }

                // Evaluate the finish proposal through the hard finish gate
                const schedDecision = schedulerDecision({
                    state: scanState,
                    evidence: evidenceLedger,
                    workItems: workItemQueue,
                    handlers: handlerInventory,
                    candidates: candidateStore,
                    investigation: investigationState,
                    target,
                    functionBoundaries,
                });

                let gateResult = evaluateFinishGate({
                    proposal: action,
                    state: scanState,
                    evidence: evidenceLedger,
                    workItems: workItemQueue,
                    handlers: handlerInventory,
                    candidates: candidateStore,
                    investigation: investigationState,
                    scheduler: schedDecision,
                    target: {
                        filePath: target.filePath,
                        fileContent: target.fileContent,
                        segment: segment ? { startLine: segment.startLine, endLine: segment.endLine } : undefined,
                        language: target.language,
                    },
                    landing,
                    transcript,
                    ...(evidenceMode ? {
                        gateMode: 'evidence' as const,
                        evidenceGate: {
                            currentLeads,
                            deliveredRanges: targetDeliveredRanges(),
                            targetRange: evidenceTargetRange,
                            openLeadsRejectedOnce,
                            findings: scopedFinish.inRange,
                            connectedFiles: assuranceGrid?.inventory?.connected,
                            gridCells: assuranceGrid?.cells,
                            doneRuleRejections,
                        },
                    } : {}),
                    unreadRangeRejections,
                    ...(assuranceGrid ? {
                        assuranceGate: {
                            problems: assuranceGrid.gateProblems(assuranceScope),
                            isFullyClosed: assuranceGrid.isFullyClosed(assuranceScope),
                            redteamDone: assuranceRedteamDone,
                            weakCellRejections,
                        },
                    } : {}),
                });

                // Finish-loop escape: when the identical gate reasons have
                // rejected several consecutive finishes, the recovery loop
                // cannot converge — accept this finish as forced-incomplete
                // (the same salvage semantics as the 75% soft deadline)
                // instead of looping to the wall clock.
                if (!gateResult.accepted) {
                    if (gateResult.reasons.some(r => r.code === 'open-leads')) openLeadsRejectedOnce = true;
                    if (gateResult.reasons.some(r => r.code === 'connected-file-unread' || r.code === 'high-risk-cell-no-evidence')) doneRuleRejections++;
                    if (gateResult.reasons.some(r => r.code === 'assurance-weak-cell')) weakCellRejections++;
                    if (gateResult.reasons.some(r => r.code === 'high-priority-unread-range')) unreadRangeRejections++;
                    trackFinishRejection(finishLoop, gateResult.reasons, candidateStore.getActive().length);
                    if (finishLoopEscaped(finishLoop)) {
                        const loopNote = `[FINISH GATE LOOP DETECTED] The same gate reasons have now rejected ${finishLoop.rejections} consecutive finishes. Accepting this finish as forced-incomplete — unresolved items are recorded as coverage gaps instead of looping to the wall clock.`;
                        transcript.push({
                            action: { type: 'system_event', eventType: 'finish_gate', message: loopNote } as any,
                            observation: loopNote,
                        });
                        gateResult = {
                            ...gateResult,
                            accepted: true,
                            mode: 'forced-incomplete',
                            normalizedFinish: gateResult.normalizedFinish ?? action,
                        };
                    }
                }

                if (gateResult.accepted) {
                    const lateRt = await executeRedteamRound(action);
                    if (lateRt.ran && lateRt.hasNewHighRisk) {
                        const rtNote = `RED TEAM ROUND ${assuranceRedteamRounds}: ${lateRt.addedCount} new cell(s) added. ${lateRt.justification ?? 'Continue investigating the new cells.'}`;
                        transcript.push({
                            action: { type: 'system_event', eventType: 'finish_gate', message: rtNote } as any,
                            observation: rtNote,
                        });
                        continue;
                    }
                    trace.logRunCompleted('completed');
                    if (gateResult.mode === 'forced-incomplete') {
                        terminateScan(scanState, 'forced_incomplete', 'Budget exhausted with incomplete investigation');
                        qualityTracker.recordForcedTermination('forced_incomplete');
                    } else {
                        terminateScan(scanState, 'agent_finish', gateResult.normalizedFinish?.summary);
                        qualityTracker.recordTermination('agent_finish');
                    }

                    // Merge gate-generated coverage gaps with model-provided gaps
                    let coverageGaps = action.coverageGaps ?? [];
                    if (gateResult.coverageGaps) {
                        coverageGaps = [...coverageGaps, ...gateResult.coverageGaps];
                    }
                    if (evidenceMode) {
                        const leadGaps = openLeadGaps(new Set(coverageGaps.map(g => g.title)), action);
                        if (leadGaps.length > 0) coverageGaps = [...coverageGaps, ...leadGaps];
                    }

                    const covSummary = investigationState.getCoverageSummary(target.filePath);
                    qualityTracker.recordCoverage(covSummary.totalLines, covSummary.coveredLines, covSummary.uncoveredRangeCount, covSummary.largestUncoveredRange);
                    qualityTracker.recordBudget(stepsTaken, stepsGranted, extensionsGranted, costSpentUsd, budget.costCapUsd, wallClockMs, Date.now() - startTime);

                    const investigationNotes = [...(action.investigationNotes ?? []), ...scopedFinish.notes];
                    const acceptedFindings = withOpenQuestions(withReview(sanitizeFindings(scopedFinish.inRange)), gateResult.advice ?? []);
                    for (const candidate of candidateStore.getActive()) {
                        if (candidate.status === 'discovered' || candidate.status === 'investigating' || candidate.status === 'supported') {
                            if (candidateIsReported(candidate, acceptedFindings)) continue;
                            const missingDims = candidate.requiredProofDimensions?.filter(d =>
                                !candidate.satisfiedDimensions?.includes(d),
                            ) || [];
                            investigationNotes.push({
                                title: candidate.claim,
                                detail: `Reported in an earlier finish but not in the final report. Status: ${candidate.status}. Missing proof dimensions: ${missingDims.join(', ') || 'none'}. Evidence refs: ${candidate.evidenceRefs.length}.`,
                                file: candidate.locations[0]?.filePath || target.filePath,
                                line: candidate.locations[0]?.line,
                                verificationLevel: 'logic-confirmed' as any,
                                rootCauseId: candidate.rootCauseId,
                                requiredEvidence: missingDims.map(d => `Satisfy the ${d} proof dimension`),
                                priority: candidate.severity === 'critical' || candidate.severity === 'high' ? 'high' : 'medium',
                            });
                            candidateStore.setUnproven(candidate.id, `Converted to note: missing proof dimensions ${missingDims.join(', ')}`);
                        }
                    }

                    return closeRun({
                        status: 'completed',
                        findings: acceptedFindings,
                        investigationNotes,
                        coverageGaps,
                        transcript,
                        stepsUsed: stepsTaken,
                        stepsGranted,
                        extensionsGranted,
                        costSpentUsd,
                        terminationReason: gateResult.mode === 'forced-incomplete' ? 'forced_incomplete' : 'agent_finish',
                        summary: action.summary,
                        qualityMetrics: qualityTracker.getMetrics(),
                        ...(assuranceGrid ? { assurance: assuranceGrid.toResult(assuranceScope) } : {}),
                    });
                }

                // Finish rejected — continue investigation
                trace.logToolBlocked('finish', `Finish rejected: ${gateResult.reasons.map(r => r.description).join('; ')}`);
                qualityTracker.recordFinishRejection();
                lastFinishRejectionReasons = gateResult.reasons.map(r => r.description);

                // Add a system event so the model sees the rejection
                const rejectionMessage = evidenceMode
                    ? `FINISH REJECTED — address these before calling finish again:\n${gateResult.reasons.map(r => `  - ${r.description}`).join('\n')}`
                    : `FINISH REJECTED — your investigation is incomplete:\n${gateResult.reasons.map(r => `  - ${r.description}`).join('\n')}\n\nYou must complete the remaining investigation steps before calling finish.${gateResult.recoveryAction ? `\n\nYour next action MUST be: ${gateResult.recoveryAction.type}` : ''}`;
                const finishNotebook = evidenceMode
                    ? {
                        ...(typeof action.memo === 'string' ? { memo: action.memo } : {}),
                        ...(Array.isArray(action.leads) ? { leads: action.leads } : {}),
                    }
                    : {};
                transcript.push({
                    action: {
                        type: 'system_event',
                        eventType: 'finish_rejected',
                        message: rejectionMessage,
                        ...finishNotebook,
                    } as any,
                    observation: rejectionMessage,
                });

                // Execute the recovery action if the scheduler has one
                if (gateResult.recoveryAction) {
                    const recoveryAction = gateResult.recoveryAction;
                    stepsTaken++;
                    budget.stepsRemaining--;
                    scanState.budget.stepsUsed = stepsTaken;
                    scanState.budget.stepsRemaining = budget.stepsRemaining;
                    trace.nextStep();
                    trace.logActionSelected(recoveryAction.type, 'finish-gate-recovery', false);
                    if (options.onProgress) {
                        options.onProgress(stepsTaken, stepsGranted, `Step ${stepsTaken}: finish-gate recovery: ${describeAction(recoveryAction)}`);
                    }

                    let recoveryObservation: string;
                    if (recoveryAction.type === 'read_file') {
                        const readResult = await executeReadFileAction(recoveryAction, ctx);
                        recoveryObservation = readResult.observation;
                        if (readResult.totalLines > 0) {
                            investigationState.recordActualRead(
                                (recoveryAction as any).path,
                                readResult.actualStart,
                                readResult.actualEnd,
                                readResult.totalLines,
                                readResult.truncated,
                            );
                            if (readResult.actualStart > 0 && readResult.actualEnd >= readResult.actualStart) {
                                markHandlersCoveredBy(String((recoveryAction as any).path || target.filePath), readResult.actualStart, readResult.actualEnd);
                                logDeliveredRead(String((recoveryAction as any).path || target.filePath), readResult.actualStart, readResult.actualEnd);
                            }
                        }
                    } else {
                        recoveryObservation = await executeAction(recoveryAction, ctx, startResp.runId, client, target, executeOpts);
                    }
                    qualityTracker.recordToolUse(recoveryAction.type); investigationState.recordToolUse(recoveryAction.type);
                    recordActionEvidence(recoveryAction, stepsTaken, 'recovery');
                    trace.logToolCompleted(recoveryAction.type, recoveryObservation);
                    transcript.push({ action: recoveryAction, observation: `[FINISH GATE RECOVERY] ${recoveryObservation}` });
                }

                continue;
            }

            // Sync candidates-verified: when all candidates are ready for the
            // Juror (supported or terminal) or there are none, the
            // candidates-verified step is complete.
            if (candidateStore.allReadyForJuror()) {
                investigationState.markCandidatesVerified();
            }

            // Execute the action locally
            let observation: string;
            let wasBlocked = false;
            let flowResult: import('./agentScanProtocol').StructuredFlowResult | null = null;
            let deliveredRead: LineRange | null = null;
            let readSkipped = false;
            // Reset progress flag — only set to true when actual progress is made
            meaningfulProgressSinceRecovery = false;

            if (action.type === 'read_file') {
                const normalizedPath = action.path.replace(/\\/g, '/').toLowerCase();
                let totalLines: number | undefined;
                let readFileContent: string | undefined;
                try {
                    const fs = require('fs');
                    const abs = require('path').resolve(ctx.workspaceRoot, action.path);
                    const content = fs.readFileSync(abs, 'utf8');
                    totalLines = content.split('\n').length;
                    readFileContent = content;
                    investigationState.recordLineDensity(action.path, content);
                } catch { /* best-effort */ }
                if (readFileContent === undefined && isTargetPath(action.path) && typeof target.fileContent === 'string') {
                    readFileContent = target.fileContent;
                }

                const readValue = investigationState.classifyRead(
                    action.path, action.startLine, action.endLine, totalLines,
                );
                const checklist = investigationState.formatChecklistForPrompt();
                const checklistSuffix = evidenceMode ? '' : `\n\n${checklist}`;
                const fileMax = maxReadsForFile(action.path);
                const scopedRead = !!segment && isTargetPath(action.path);
                const count = scopedRead ? segmentReadCount : investigationState.getReadCount(action.path);

                let coverageDigest: string | null = null;
                if (coverageReReads && readValue.classification !== 'invalid' && readValue.classification !== 'function-map') {
                    const knownTotal = totalLines ?? (readFileContent !== undefined ? readFileContent.split('\n').length : undefined);
                    const hasRange = typeof action.startLine === 'number' || typeof action.endLine === 'number';
                    if (hasRange || knownTotal !== undefined) {
                        const parsed = InvestigationState.parseRange(action.startLine, action.endLine, knownTotal);
                        const requested = knownTotal !== undefined
                            ? { start: Math.max(1, parsed.start), end: Math.min(parsed.end, knownTotal) }
                            : parsed;
                        if (requested.start <= requested.end) {
                            const reRead = coverageReReadCheck(requested, deliveredReadsFor(action.path));
                            if (reRead.skip) {
                                coverageDigest = redactText(formatCoverageReReadObservation(requested, reRead.sources, readFileContent));
                            }
                        }
                    }
                }

                if (coverageDigest !== null) {
                    qualityTracker.recordRead('coverage-digest', false);
                    observation = coverageDigest;
                    readSkipped = true;
                } else if (!coverageReReads && readValue.classification === 'duplicate') {
                    qualityTracker.recordRead('duplicate', false);
                    investigationState.recordBlockedRead(action.path);
                    const nextHint = readValue.nextUnreadRange
                        ? `\nNext unread range: lines ${readValue.nextUnreadRange.start}-${readValue.nextUnreadRange.end}. Use read_file with startLine=${readValue.nextUnreadRange.start} and endLine=${readValue.nextUnreadRange.end}.`
                        : '';
                    observation = `BLOCKED: Lines ${action.startLine || 'all'}-${action.endLine || 'all'} of "${action.path}" are one of your last ${harness.fullReadWindow} reads and are still shown in full in the transcript above. Use that content, or analyze it with trace_flow/check_guard/check_policy.${nextHint}${checklistSuffix}`;
                    wasBlocked = true;
                } else if (!coverageReReads && readValue.classification === 'high-overlap') {
                    qualityTracker.recordRead('high-overlap', false);
                    investigationState.recordBlockedRead(action.path);
                    const nextHint = readValue.nextUnreadRange
                        ? `\nNext unread range: lines ${readValue.nextUnreadRange.start}-${readValue.nextUnreadRange.end}. Use read_file with startLine=${readValue.nextUnreadRange.start} and endLine=${readValue.nextUnreadRange.end}.`
                        : '';
                    const visibleList = investigationState.getVisibleRanges(action.path).map(r => `${r.start}-${r.end}`).join(', ');
                    observation = `BLOCKED: Lines ${action.startLine || 1}-${action.endLine || totalLines || '?'} of "${action.path}" mostly overlap lines ${visibleList}, which are among your last ${harness.fullReadWindow} reads and still shown in full in the transcript above. Read a DIFFERENT section or use trace_flow/check_guard/check_policy to analyze that content.${nextHint}${checklistSuffix}`;
                    wasBlocked = true;
                } else if (readValue.classification === 'invalid') {
                    qualityTracker.recordRead('invalid', false);
                    investigationState.recordBlockedRead(action.path);
                    observation = `BLOCKED: Invalid range for "${action.path}" (startLine=${action.startLine}, endLine=${action.endLine}). The requested range is inverted or out of bounds. Use a valid line range.${checklistSuffix}`;
                    wasBlocked = true;
                } else if (readValue.classification === 'function-map') {
                    qualityTracker.recordRead('function-map', false);
                    investigationState.recordBlockedRead(action.path);
                    const nextHint = readValue.nextUnreadRange
                        ? `\nNext unread range: lines ${readValue.nextUnreadRange.start}-${readValue.nextUnreadRange.end}. Use read_file with startLine=${readValue.nextUnreadRange.start} and endLine=${readValue.nextUnreadRange.end}.`
                        : '';
                    observation = `BLOCKED: The function map for "${action.path}" is already in the transcript above — it delivers no source coverage. Use read_file with explicit startLine/endLine to read the actual code.${nextHint}${checklistSuffix}`;
                    wasBlocked = true;
                } else {
                    const readResult = await executeReadFileAction(action, ctx);
                    observation = readResult.observation;
                    const windowRepeat = readValue.classification === 'duplicate' || readValue.classification === 'high-overlap';
                    qualityTracker.recordRead(windowRepeat ? 're-read' : readValue.classification, readResult.truncated);

                    // Record coverage for the DELIVERED range only. A ranged
                    // read on a dense file can be cut at the observation
                    // cap — the executor reports the last line actually
                    // delivered, and recording only that range leaves the
                    // cut-off tail re-readable instead of silently marking
                    // it covered.
                    if (readResult.totalLines > 0 && readResult.actualStart > 0 && readResult.actualEnd >= readResult.actualStart) {
                        investigationState.recordActualRead(
                            action.path,
                            readResult.actualStart,
                            readResult.actualEnd,
                            readResult.totalLines,
                            readResult.truncated,
                        );
                        deliveredRead = { start: readResult.actualStart, end: readResult.actualEnd };
                        logDeliveredRead(action.path, readResult.actualStart, readResult.actualEnd);
                        const rangeKey = `${normalizedPath}:${readResult.actualStart || 0}:${readResult.actualEnd || 0}`;
                        readFiles.add(rangeKey);
                        if (scopedRead && readResult.actualEnd >= segment!.startLine && readResult.actualStart <= segment!.endLine) {
                            segmentReadCount++;
                        }
                        qualityTracker.recordToolUse('read_file'); investigationState.recordToolUse('read_file');
                        meaningfulProgressSinceLastExtension = true;
                        meaningfulProgressSinceRecovery = true;

                        if (count >= fileMax) {
                            observation += `\n\nNOTE: You have read "${action.path}" ${count + 1} times. Consider using search_code, trace_flow, check_guard, or check_policy to analyze the code you've read. If you have enough evidence, call finish to report your findings.${checklistSuffix}`;
                        }
                    } else if (readResult.totalLines > 0 && readResult.truncated) {
                        // Function-map read (large file, no range): no
                        // content lines delivered. recordActualRead registers
                        // the fnmap key so an immediate identical repeat is
                        // blocked with a ranged-read hint.
                        investigationState.recordActualRead(
                            action.path,
                            readResult.actualStart,
                            readResult.actualEnd,
                            readResult.totalLines,
                            readResult.truncated,
                        );
                        qualityTracker.recordToolUse('read_file'); investigationState.recordToolUse('read_file');
                        meaningfulProgressSinceLastExtension = false;
                        meaningfulProgressSinceRecovery = false;
                    } else {
                        investigationState.recordBlockedRead(action.path);
                    }
                }
            } else {
                // Dedup non-read tools: prevent the agent from calling the
                // same search_code("foo") or trace_flow("bar.ts") repeatedly.
                // Build a key from the action type + its primary argument.
                let toolKey = '';
                if (action.type === 'search_code') {
                    toolKey = `search_code:${(action as any).pattern || ''}:${(action as any).glob || ''}`;
                } else if (action.type === 'trace_flow' || action.type === 'trace_flow_cross_file') {
                    toolKey = `${action.type}:${(action as any).filePath || ''}`;
                } else if (action.type === 'check_guard') {
                    toolKey = `check_guard:${(action as any).guardName || ''}:${(action as any).attackType || ''}`;
                } else if (action.type === 'check_policy') {
                    toolKey = `check_policy:${(action as any).filePath || ''}`;
                } else if (action.type === 'call_graph') {
                    toolKey = `call_graph:${(action as any).filePath || ''}:${(action as any).functionName || ''}`;
                } else if (action.type === 'git_blame') {
                    toolKey = `git_blame:${(action as any).filePath || ''}:${(action as any).startLine || 0}:${(action as any).endLine || 0}`;
                } else if (action.type === 'git_history') {
                    toolKey = `git_history:${(action as any).filePath || ''}:${(action as any).functionName || ''}`;
                } else if (action.type === 'git_diff') {
                    toolKey = `git_diff:${(action as any).baseRef || ''}:${(action as any).headRef || 'HEAD'}`;
                } else if (action.type === 'check_dependencies') {
                    toolKey = `check_dependencies`;
                } else if (action.type === 'read_config') {
                    toolKey = `read_config:${(action as any).configKind || 'all'}`;
                } else if (action.type === 'run_tests') {
                    const a = action as any;
                    if (a.mode === 'existing') {
                        toolKey = `run_tests:existing:${(a.testFiles || []).join(',')}:${a.testPattern || ''}:${a.packageManager || ''}`;
                    } else {
                        const crypto = require('crypto');
                        const scriptHash = a.script ? crypto.createHash('sha256').update(a.script).digest('hex').substring(0, 16) : '';
                        toolKey = `run_tests:generated:${a.runner || ''}:${scriptHash}`;
                    }
                }

                if (toolKey) {
                    // Check for equivalent search intent (same terms, different
                    // order) before the raw toolKey dedup.
                    if (action.type === 'search_code') {
                        const pattern = (action as any).pattern || '';
                        const normalized = normalizeSearchPattern(pattern);
                        let isEquivalent = false;
                        for (const prev of searchedPatterns) {
                            if (isEquivalentSearchIntent(prev, pattern)) {
                                isEquivalent = true;
                                break;
                            }
                        }
                        if (isEquivalent) {
                            equivalentSearchCount++;
                            if (equivalentSearchCount >= 2) {
                                observation = `BLOCKED: This search is equivalent to a previous search (same terms, different order). The results are in the transcript above. Use call_graph, a targeted read_file with specific line numbers, or trace_flow_cross_file instead.`;
                                wasBlocked = true;
                                observation = withChecklist(observation);
                                // Skip execution — jump to the blocked handling
                                transcript.push({ action, observation });
                                trace.logToolBlocked(action.type, observation.slice(0, 200));
                                consecutiveBlockedReads++;
                                continue;
                            }
                        }
                        searchedPatterns.add(normalized);
                    }

                    const count = (toolCallCounts.get(toolKey) || 0) + 1;
                    toolCallCounts.set(toolKey, count);
                    if (count > MAX_SAME_TOOL_CALL) {
                        observation = `You have already called this exact tool with the same arguments ${MAX_SAME_TOOL_CALL} times. The result is in the transcript above. Use a DIFFERENT tool, different arguments, or call finish to report your findings.`;
                        wasBlocked = true;
                    } else {
                        if (action.type === 'trace_flow' || action.type === 'trace_flow_cross_file') {
                            const flowAction = await executeFlowAction(action, ctx, startResp.runId, client, target, executeOpts);
                            observation = flowAction.observation;
                            flowResult = flowAction.flowResult;
                        } else {
                            observation = await executeAction(action, ctx, startResp.runId, client, target, executeOpts);
                        }
                        qualityTracker.recordToolUse(action.type); investigationState.recordToolUse(action.type);
                        if (action.type === 'search_code') {
                            investigationState.recordSymbolSearch((action as any).pattern || '');
                        }
                        // First call with these args = meaningful progress.
                        // Repeated call (count > 1) does NOT reset recovery state.
                        const isFirstCall = count === 1;
                        meaningfulProgressSinceLastExtension = isFirstCall;
                        if (isFirstCall) {
                            meaningfulProgressSinceRecovery = true;
                        }
                    }
                } else {
                    if (action.type === 'trace_flow' || action.type === 'trace_flow_cross_file') {
                        const flowAction = await executeFlowAction(action, ctx, startResp.runId, client, target, executeOpts);
                        observation = flowAction.observation;
                        flowResult = flowAction.flowResult;
                    } else {
                        observation = await executeAction(action, ctx, startResp.runId, client, target, executeOpts);
                    }
                    qualityTracker.recordToolUse(action.type); investigationState.recordToolUse(action.type);
                    meaningfulProgressSinceLastExtension = true;
                    meaningfulProgressSinceRecovery = true;
                }
            }

            // Track consecutive blocked reads — quality-first: don't
            // force-finish while unread ranges remain and budget is available.
            // Instead, force a deterministic recovery action.
            if (wasBlocked) {
                trace.logToolBlocked(action.type, observation.slice(0, 200));
                consecutiveBlockedReads++;
                scanState.recovery.consecutiveBlockedActions = consecutiveBlockedReads;
                scanState.recovery.totalBlockedActions++;
                scanState.recovery.consecutiveModelBlockedActions = consecutiveBlockedReads;
                scanState.recovery.totalModelBlockedActions++;
                scanState.recovery.lastBlockedAction = action.type;
                scanState.recovery.meaningfulProgressSinceRecovery = false;
                const recoveryLimit = AGENT_SCAN_DEFAULTS.blockedReadRecoveryLimit;

                if (consecutiveBlockedReads >= 2 && consecutiveBlockedReads < 3) {
                    observation += `\n\nRECOVERY REQUIRED: You have been blocked ${consecutiveBlockedReads} time(s). Use an analysis tool (trace_flow, check_guard, check_policy) or read a different file.`;
                }

                if (consecutiveBlockedReads >= recoveryLimit) {
                    const hasBudget = budget.stepsRemaining > 0 && costSpentUsd < budget.costCapUsd;
                    const hasWallClock = Date.now() - startTime < wallClockMs;

                    if (hasBudget && hasWallClock) {
                        console.warn(`[Agent Scan Loop] ${consecutiveBlockedReads} consecutive blocked reads — forcing deterministic recovery via scheduler.`);
                    } else {
                        console.warn(`[Agent Scan Loop] ${consecutiveBlockedReads} consecutive blocked reads — no recovery available, terminating as incomplete.`);
                        transcript.push({ action, observation });
                        trace.logRunCompleted('incomplete');
                        const allGaps = buildCoverageGaps();
                        terminateScan(scanState, 'blocked_read_recovery', `Agent stuck re-reading files. ${allGaps.length} coverage gaps.`);
                        qualityTracker.recordForcedTermination('blocked_read_recovery');
                        const covSummary = investigationState.getCoverageSummary(target.filePath);
                        qualityTracker.recordCoverage(covSummary.totalLines, covSummary.coveredLines, covSummary.uncoveredRangeCount, covSummary.largestUncoveredRange);
                        qualityTracker.recordBudget(stepsTaken, stepsGranted, extensionsGranted, costSpentUsd, budget.costCapUsd, wallClockMs, Date.now() - startTime);
                        return closeRun({
                            status: 'incomplete',
                            findings: [],
                            transcript,
                            stepsUsed: stepsTaken,
                            stepsGranted,
                            extensionsGranted,
                            costSpentUsd,
                            terminationReason: 'blocked_read_recovery',
                            summary: `Investigation cut short — agent was stuck re-reading files. ${allGaps.length} coverage gaps identified.`,
                            investigationNotes: [],
                            coverageGaps: allGaps,
                        });
                    }
                }
            } else {
                trace.logToolCompleted(action.type, observation);
                // Only reset the blocked counter when meaningful progress was
                // made. Repeated searches and truncated reads do NOT reset
                // recovery state — only new coverage, new symbols, or new
                // tool calls (first invocation with these args) do.
                if (meaningfulProgressSinceRecovery) {
                    consecutiveBlockedReads = 0;
                    scanState.recovery.consecutiveBlockedActions = 0;
                    scanState.recovery.consecutiveModelBlockedActions = 0;
                    scanState.recovery.consecutiveRecoveryFailures = 0;
                    scanState.recovery.meaningfulProgressSinceRecovery = true;
                }
            }

            // The agent needs both the action it tried and the block/observation
            // message — the original {action, observation} pair carries both.
            // We don't need a separate system_event for blocked (unlike
            // critique, the blocked case is tied to an action the agent took).
            transcript.push({ action, observation });

            if (assuranceGrid && Array.isArray((action as any).cellUpdates)) {
                assuranceGrid.applyCellUpdates((action as any).cellUpdates, targetDeliveredRanges(), assuranceScope);
            }

            // Link evidence to candidates: when the agent runs a verification
            // action (trace_flow, check_guard, check_policy, trace_flow_cross_file)
            // on a file that matches a candidate's location, add evidence to
            // that candidate. This auto-transitions candidates through
            // discovered → investigating → supported as evidence accumulates.
            if (!wasBlocked && candidateStore.size() > 0) {
                const verificationActions = new Set([
                    'trace_flow', 'trace_flow_cross_file', 'check_guard', 'check_policy',
                ]);
                if (verificationActions.has(action.type)) {
                    const actionFile = (action as any).filePath || (action as any).path || target.filePath;
                    const actionFileNorm = String(actionFile).replace(/\\/g, '/').toLowerCase();
                    for (const candidate of candidateStore.getAll()) {
                        const matchesLocation = candidate.locations.some(
                            loc => loc.filePath.replace(/\\/g, '/').toLowerCase() === actionFileNorm,
                        );
                        if (matchesLocation) {
                            const evidenceId = `${action.type}:${actionFileNorm}:${stepsTaken}`;
                            const category = action.type === 'trace_flow' || action.type === 'trace_flow_cross_file' ? 'flow' as const
                                : action.type === 'check_guard' ? 'guard' as const
                                : action.type === 'check_policy' ? 'policy' as const
                                : undefined;
                            candidateStore.addEvidence(candidate.id, evidenceId, category);
                        }
                    }
                }
                if (action.type === 'read_file' && candidateStore.size() > 0) {
                    for (const candidate of candidateStore.getAll()) {
                        if (candidate.evidenceCategories?.includes('source') === true) continue;
                        const { vulnDelivered } = candidateLinesDelivered(candidate, investigationState, target.filePath, targetDeliveredRanges());
                        if (vulnDelivered) {
                            const loc = candidate.locations[0];
                            candidateStore.addEvidence(candidate.id, `source:${loc?.filePath}:${stepsTaken}`, 'source', 'source');
                        }
                    }
                }
            }

            // Link evidence to work items and the evidence ledger: when the
            // agent runs an action on a file that matches a work item's
            // target files, add evidence and resolve the work item if it has
            // enough evidence. The ledger record populates requirements so
            // the scheduler can suggest actions for unsatisfied requirements
            // and the finish gate can verify all evidence requirements are
            // met. Deterministic-recovery executions go through the same
            // path (see recordActionEvidence).
            if (!wasBlocked && !readSkipped) {
                recordActionEvidence(action, stepsTaken, 'model');
            }

            // Re-sync candidates-verified after evidence linking
            if (candidateStore.allReadyForJuror()) {
                investigationState.markCandidatesVerified();
            }

            // Flow verification: classify trace_flow/trace_flow_cross_file
            // results using structured data from the executor, not observation
            // text heuristics. This prevents the cross-file-flow checklist step
            // from completing until a flow result has been explicitly classified.
            if (action.type === 'trace_flow' || action.type === 'trace_flow_cross_file') {
                const flowFile = String((action as any).filePath || target.filePath);
                if (wasBlocked) {
                    investigationState.recordFlowVerification(flowFile, action.type, 'blocked', 0, 'Action was blocked');
                } else if (flowResult) {
                    investigationState.recordFlowVerification(
                        flowFile,
                        action.type,
                        flowResult.status,
                        flowResult.hops.length,
                        flowResult.error || `${flowResult.hops.length} hop(s)`,
                        {
                            source: flowResult.source,
                            sink: flowResult.sink,
                            hops: flowResult.hops,
                            flows: flowResult.flows,
                            truncated: flowResult.truncated,
                            error: flowResult.error,
                        },
                    );
                } else {
                    investigationState.recordFlowVerification(flowFile, action.type, 'inconclusive', 0, 'No structured flow result available');
                }
            }
            if (!wasBlocked && action.type === 'check_guard') {
                const guardMatch = /^Guard "[^"]*" vs \S+: (EFFECTIVE|NOT EFFECTIVE)\nReason: ([^\n]*)/.exec(observation);
                if (guardMatch) {
                    investigationState.recordGuardResult({
                        filePath: String((action as any).filePath || target.filePath),
                        guardName: String((action as any).guardName || ''),
                        attackType: (action as any).attackType,
                        effective: guardMatch[1] === 'EFFECTIVE',
                        reason: guardMatch[2],
                    });
                }
            }
            if (!wasBlocked && candidateStore.size() > 0 && (action.type === 'trace_flow' || action.type === 'trace_flow_cross_file' || action.type === 'check_guard')) {
                candidateStore.applyFlowEvidence(investigationState.getTracedFlowPaths(), investigationState.getGuardResults());
                if (candidateStore.allReadyForJuror()) {
                    investigationState.markCandidatesVerified();
                }
            }
            const scopedHandlerCount = handlersInScope().length;
            if (scopedHandlerCount === 0 && !investigationState.getCompletedSteps().includes('all-handlers-reviewed' as any)) {
                investigationState.markAllHandlersReviewed();
            }
            if (!wasBlocked && scopedHandlerCount === 0 && action.type === 'search_code') {
                evidenceLedger.markInventoryEmpty();
            }

            if (!wasBlocked && !readSkipped && action.type === 'read_file' && handlerInventory.size() > 0) {
                markHandlersCoveredBy(
                    String((action as any).path || target.filePath),
                    deliveredRead?.start ?? ((action as any).startLine || 1),
                    deliveredRead?.end ?? ((action as any).endLine || 9999),
                );
            }

            // Deterministic recovery: on the third consecutive blocked read,
            // skip the API and directly execute a recovery action selected by
            // the scheduler. This prevents wasting API calls on an agent that
            // is stuck re-reading files. Track recovery fingerprints to avoid
            // repeating the same recovery action. Terminate after
            // RECOVERY_FAILURE_LIMIT failures without progress.
            if (wasBlocked && consecutiveBlockedReads >= 3) {
                const schedDecision = schedulerDecision({
                    state: scanState,
                    evidence: evidenceLedger,
                    workItems: workItemQueue,
                    handlers: handlerInventory,
                    candidates: candidateStore,
                    investigation: investigationState,
                    target,
                    functionBoundaries,
                });

                const recoveryAction = schedDecision.action || null;
                if (recoveryAction) {
                    const fp = actionFingerprint(recoveryAction);
                    const isDuplicate = attemptedRecoveryFingerprints.has(fp);
                    scanState.recovery.totalRecoveryAttempts++;
                    scanState.recovery.lastRecoveryAction = recoveryAction.type;

                    if (isDuplicate) {
                        scanState.recovery.consecutiveRecoveryFailures++;
                        scanState.recovery.lastFailureReason = `Duplicate recovery action: ${fp}`;
                        console.warn(`[Agent Scan Loop] Duplicate recovery action rejected: ${fp}. Failures: ${scanState.recovery.consecutiveRecoveryFailures}/${RECOVERY_FAILURE_LIMIT}`);

                        if (scanState.recovery.consecutiveRecoveryFailures >= RECOVERY_FAILURE_LIMIT) {
                            console.warn(`[Agent Scan Loop] ${RECOVERY_FAILURE_LIMIT} recovery failures without progress — terminating as incomplete.`);
                            transcript.push({ action, observation });
                            trace.logRunCompleted('incomplete');
                            terminateScan(scanState, 'blocked_read_recovery', `${RECOVERY_FAILURE_LIMIT} recovery failures without progress.`);
                            qualityTracker.recordForcedTermination('blocked_read_recovery');
                            const covSummary = investigationState.getCoverageSummary(target.filePath);
                            qualityTracker.recordCoverage(covSummary.totalLines, covSummary.coveredLines, covSummary.uncoveredRangeCount, covSummary.largestUncoveredRange);
                            qualityTracker.recordBudget(stepsTaken, stepsGranted, extensionsGranted, costSpentUsd, budget.costCapUsd, wallClockMs, Date.now() - startTime);
                            const incompleteSteps = investigationState.getIncompleteSteps();
                            const autoGaps = incompleteSteps.map(step => ({
                                title: `Investigation step not completed: ${step}`,
                                detail: `The agent was terminated after ${RECOVERY_FAILURE_LIMIT} recovery failures without completing this required step: ${step}.`,
                                file: target.filePath,
                                requiredEvidence: [`Complete the ${step} step`],
                                suggestedNextAction: 'continue investigation',
                                priority: 'high' as const,
                            }));
                            const unresolvedTasks = investigationState.getUnresolvedTasks();
                            const taskGaps = unresolvedTasks.map(task => ({
                                title: `Architecture risk unresolved: ${task.claim}`,
                                detail: `This architecture-risk task was not resolved: ${task.claim}. Required evidence: ${task.requiredEvidence.join('; ')}.`,
                                file: task.targetFiles[0] || target.filePath,
                                requiredEvidence: task.requiredEvidence,
                                suggestedNextAction: task.requiredTools[0] || 'continue investigation',
                                priority: 'high' as const,
                            }));
                            const uncoveredRanges = investigationState.getUncoveredRanges(target.filePath);
                            const rangeGaps = uncoveredRanges.map(r => ({
                                title: `Unread range: lines ${r.start}-${r.end} of ${target.filePath}`,
                                detail: `This range was never read during the investigation.`,
                                file: target.filePath,
                                requiredEvidence: [`Read lines ${r.start}-${r.end}`],
                                suggestedNextAction: 'read_file',
                                priority: 'high' as const,
                            }));
                            return closeRun({
                                status: 'incomplete',
                                findings: [],
                                transcript,
                                stepsUsed: stepsTaken,
                                stepsGranted,
                                extensionsGranted,
                                costSpentUsd,
                                terminationReason: 'blocked_read_recovery',
                                summary: `Investigation incomplete — ${RECOVERY_FAILURE_LIMIT} recovery failures without progress. Model blocked ${scanState.recovery.totalModelBlockedActions} time(s), recovery attempted ${scanState.recovery.totalRecoveryAttempts} time(s).`,
                                investigationNotes: [],
                                coverageGaps: [...autoGaps, ...taskGaps, ...rangeGaps],
                            });
                        }
                    } else {
                        attemptedRecoveryFingerprints.add(fp);
                        stepsTaken++;
                        budget.stepsRemaining--;
                        scanState.budget.stepsUsed = stepsTaken;
                        scanState.budget.stepsRemaining = budget.stepsRemaining;
                        trace.nextStep();
                        trace.logActionSelected(recoveryAction.type, 'deterministic-recovery', false);
                        if (options.onProgress) {
                            options.onProgress(stepsTaken, stepsGranted, `Step ${stepsTaken}: deterministic recovery: ${describeAction(recoveryAction)}`);
                        }

                        let recoveryObservation: string;
                        let recoveryMadeProgress = false;
                        if (recoveryAction.type === 'read_file') {
                            const readResult = await executeReadFileAction(recoveryAction, ctx);
                            recoveryObservation = readResult.observation;
                            if (readResult.totalLines > 0) {
                                // Record the DELIVERED range only — a ranged
                                // recovery read on a dense file can be cut
                                // at the observation cap; recording only the
                                // delivered lines keeps the cut-off tail
                                // re-readable. Function-map results (0/0)
                                // register the fnmap key without coverage.
                                investigationState.recordActualRead(
                                    (recoveryAction as any).path,
                                    readResult.actualStart,
                                    readResult.actualEnd,
                                    readResult.totalLines,
                                    readResult.truncated,
                                );
                                if (readResult.actualStart > 0 && readResult.actualEnd >= readResult.actualStart) {
                                    recoveryMadeProgress = true;
                                    markHandlersCoveredBy(String((recoveryAction as any).path || target.filePath), readResult.actualStart, readResult.actualEnd);
                                    logDeliveredRead(String((recoveryAction as any).path || target.filePath), readResult.actualStart, readResult.actualEnd);
                                }
                            }
                        } else {
                            recoveryObservation = await executeAction(recoveryAction, ctx, startResp.runId, client, target, executeOpts);
                            recoveryMadeProgress = true;
                        }
                        qualityTracker.recordToolUse(recoveryAction.type); investigationState.recordToolUse(recoveryAction.type);

                        // Feed the same evidence/work-item recording as
                        // model actions so scheduler requirements actually
                        // advance — otherwise the scheduler (a pure function
                        // of unchanged state) re-proposes the identical
                        // action and its already-burned fingerprint gets
                        // rejected as a duplicate.
                        recordActionEvidence(recoveryAction, stepsTaken, 'recovery');

                        if (recoveryMadeProgress) {
                            scanState.recovery.successfulRecoveryAttempts++;
                            scanState.recovery.consecutiveRecoveryFailures = 0;
                            consecutiveBlockedReads = 0;
                            scanState.recovery.consecutiveBlockedActions = 0;
                            scanState.recovery.consecutiveModelBlockedActions = 0;
                            meaningfulProgressSinceRecovery = true;
                        } else {
                            scanState.recovery.consecutiveRecoveryFailures++;
                            scanState.recovery.lastFailureReason = `Recovery action made no progress: ${recoveryAction.type}`;
                        }
                        trace.logToolCompleted(recoveryAction.type, recoveryObservation);
                        transcript.push({ action: recoveryAction, observation: `[DETERMINISTIC RECOVERY] ${recoveryObservation}` });
                    }
                } else {
                    // Scheduler has no action — finish or let model try
                    if (schedDecision.kind === 'finish-ready') {
                        console.warn(`[Agent Scan Loop] Scheduler says finish-ready during recovery — terminating as incomplete.`);
                        transcript.push({ action, observation });
                         trace.logRunCompleted('incomplete');
                         terminateScan(scanState, 'blocked_read_recovery', 'Scheduler has no executable work during recovery.');
                         const covSummary = investigationState.getCoverageSummary(target.filePath);
                         qualityTracker.recordCoverage(covSummary.totalLines, covSummary.coveredLines, covSummary.uncoveredRangeCount, covSummary.largestUncoveredRange);
                         qualityTracker.recordBudget(stepsTaken, stepsGranted, extensionsGranted, costSpentUsd, budget.costCapUsd, wallClockMs, Date.now() - startTime);
                         return closeRun({
                             status: 'incomplete',
                             findings: [],
                             transcript,
                             stepsUsed: stepsTaken,
                             stepsGranted,
                             extensionsGranted,
                             costSpentUsd,
                             terminationReason: 'blocked_read_recovery',
                             summary: 'Investigation incomplete — scheduler determined no executable work remains during recovery.',
                             investigationNotes: [],
                             coverageGaps: [],
                         });
                    }
                }
            }
        }
    } catch (err: any) {
        if (activeRunId && !options.deferClose) {
            await closeAgentScanRun(client, activeRunId, 'failed', 'api_error', options.signal);
        }
        // Auth (401), credit (402) and limit (429) failures get a plain-language
        // sentence with a concrete remedy — a bare "Unauthorized" tells the
        // agent nothing it can act on.
        const described = describeApiError(err);
        const errorMessage = described.remedy
            ? `${err.message || String(err)} — ${described.remedy}`
            : (err.message || String(err));
        return attachCredits({
            status: 'failed',
            findings: [],
            transcript: [],
            stepsUsed: stepsTaken,
            stepsGranted,
            extensionsGranted,
            costSpentUsd,
            terminationReason: 'api_error',
            error: errorMessage,
            investigationNotes: [],
            coverageGaps: [],
        });
    }
}

export function isCoherentText(text: string): boolean {
    if (!text || text.length < 5) return false;
    const asciiLetters = (text.match(/[a-zA-Z]/g) || []).length;
    const totalChars = text.length;
    if (totalChars > 0 && asciiLetters / totalChars < 0.3) return false;
    const controlChars = (text.match(/[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFD]/g) || []).length;
    if (controlChars > 0) return false;
    const words = text.split(/\s+/).filter(w => w.length > 1);
    if (words.length < 3) return false;
    return true;
}

/**
 * Cross-repo budget contract (MCP <-> API): this 120K-char transcript budget,
 * plus the ~40K-char initial user-prompt context and the ~47K-char system
 * prompt, must ALWAYS stay under the API-side per-stage prompt budget for
 * agent-scan stages — 500,000 chars as of 2026-10 (`max_prompt_chars` in
 * scanner.yaml in the api repo). If the MCP ever raises this budget, the
 * API's `max_prompt_chars` for the agent_scan / agent_scan_critique /
 * architecture_scout / probe_plan stages must be raised FIRST, or the API
 * will truncate the step prompt (its truncation preserves the tail, but the
 * goal is to never truncate).
 */
const TRANSCRIPT_CHAR_BUDGET = 120_000;
const TRANSCRIPT_KEEP_RECENT = 12;
const TRANSCRIPT_SUMMARY_LEN = 200;

export function estimateTranscriptSize(transcript: { action: any; observation: string }[]): number {
    let size = 0;
    for (const step of transcript) {
        size += (step.observation || '').length;
        size += JSON.stringify(step.action || {}).length;
    }
    return size;
}

export function compactTranscript(transcript: { action: any; observation: string }[]): { action: any; observation: string }[] {
    const totalSize = estimateTranscriptSize(transcript);
    if (totalSize <= TRANSCRIPT_CHAR_BUDGET || transcript.length <= TRANSCRIPT_KEEP_RECENT) {
        return transcript;
    }
    const cutoff = transcript.length - TRANSCRIPT_KEEP_RECENT;
    const compacted: { action: any; observation: string }[] = [];
    for (let i = 0; i < transcript.length; i++) {
        if (i < cutoff) {
            const obs = transcript[i].observation || '';
            const actionType = transcript[i].action?.type || 'unknown';
            if (actionType === 'system_event' || actionType === 'finish') {
                compacted.push(transcript[i]);
            } else if (obs.length > TRANSCRIPT_SUMMARY_LEN) {
                compacted.push({
                    action: transcript[i].action,
                    observation: obs.slice(0, TRANSCRIPT_SUMMARY_LEN) + '\n...[compacted]',
                });
            } else {
                compacted.push(transcript[i]);
            }
        } else {
            compacted.push(transcript[i]);
        }
    }
    return compacted;
}

export function compactTranscriptAggressive(transcript: { action: any; observation: string }[]): { action: any; observation: string }[] {
    const keepRecent = 6;
    const summaryLen = 100;
    if (transcript.length <= keepRecent) {
        return transcript;
    }
    const cutoff = transcript.length - keepRecent;
    const compacted: { action: any; observation: string }[] = [];
    for (let i = 0; i < transcript.length; i++) {
        if (i < cutoff) {
            const obs = transcript[i].observation || '';
            const actionType = transcript[i].action?.type || 'unknown';
            if (actionType === 'system_event' || actionType === 'finish') {
                compacted.push(transcript[i]);
            } else if (obs.length > summaryLen) {
                compacted.push({
                    action: transcript[i].action,
                    observation: obs.slice(0, summaryLen) + '\n...[compacted]',
                });
            } else {
                compacted.push(transcript[i]);
            }
        } else {
            compacted.push(transcript[i]);
        }
    }
    return compacted;
}

const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);

function sanitizeFindingText(text: string): string {
    if (!text) return text;
    return text.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFD]/g, '').trim();
}

function validateFinding(f: any, index: number): { finding: any; issues: string[] } {
    const issues: string[] = [];
    const sanitized = { ...f };

    if (typeof sanitized.line !== 'number' || sanitized.line < 1 || !Number.isFinite(sanitized.line)) {
        issues.push(`finding[${index}]: invalid line "${sanitized.line}" — defaulting to 0`);
        sanitized.line = 0;
    }
    if (typeof sanitized.type !== 'string' || sanitized.type.trim().length === 0) {
        issues.push(`finding[${index}]: missing or empty type — defaulting to "unknown"`);
        sanitized.type = 'unknown';
    }
    if (typeof sanitized.severity !== 'string' || !VALID_SEVERITIES.has(sanitized.severity)) {
        issues.push(`finding[${index}]: invalid severity "${sanitized.severity}" — defaulting to "low"`);
        sanitized.severity = 'low';
    }
    if (typeof sanitized.confidence !== 'number' || !Number.isFinite(sanitized.confidence)) {
        issues.push(`finding[${index}]: invalid confidence — defaulting to 30`);
        sanitized.confidence = 30;
    } else {
        const c = sanitized.confidence > 0 && sanitized.confidence < 1 ? sanitized.confidence * 100 : sanitized.confidence;
        sanitized.confidence = Math.round(Math.max(0, Math.min(100, c)));
    }
    if (sanitized.lineEnd !== undefined && (typeof sanitized.lineEnd !== 'number' || sanitized.lineEnd < sanitized.line)) {
        delete sanitized.lineEnd;
    }

    sanitized.why = sanitizeFindingText(sanitized.why || '');
    if (!isCoherentText(sanitized.why)) {
        issues.push(`finding[${index}]: incoherent "why" — downgrading severity`);
        sanitized.why = `[Quality warning: model produced incoherent explanation] ${sanitized.why || '(empty)'}`;
        if (sanitized.severity === 'high' || sanitized.severity === 'critical') {
            sanitized.severity = 'medium';
        }
        sanitized.confidence = Math.min(sanitized.confidence, 30);
    }
    sanitized.evidence = sanitizeFindingText(sanitized.evidence || '');

    return { finding: sanitized, issues };
}

function findingRootCauseId(f: any): string {
    return f?.rootCause?.rootCauseId || `${f?.type}:${f?.line}`;
}

export function candidateIsReported(candidate: { rootCauseId: string; type: string; locations: { line: number }[] }, findings: any[]): boolean {
    return findings.some(f => findingRootCauseId(f) === candidate.rootCauseId
        || (f?.type === candidate.type && candidate.locations.some(l => Math.abs((f?.line ?? -999) - l.line) <= 2)));
}

export function withOpenQuestions(findings: any[], advice: { rootCauseId: string; line?: number; openQuestions: string[] }[]): any[] {
    if (advice.length === 0) return findings;
    return findings.map(f => {
        const id = findingRootCauseId(f);
        const match = advice.find(a => a.rootCauseId === id) ?? advice.find(a => a.line !== undefined && a.line === f?.line && a.rootCauseId.startsWith(`${f?.type}:`));
        return match && match.openQuestions.length > 0 ? { ...f, openQuestions: [...match.openQuestions] } : f;
    });
}

export function sanitizeFindings(findings: any[]): any[] {
    if (!Array.isArray(findings)) return [];
    const seen = new Set<string>();
    const result: any[] = [];
    for (let i = 0; i < findings.length; i++) {
        const { finding, issues } = validateFinding(findings[i], i);
        const dedupKey = `${finding.type}:${finding.line}`;
        if (seen.has(dedupKey)) {
            continue;
        }
        seen.add(dedupKey);
        result.push(finding);
    }
    return result;
}

function describeAction(action: AgentScanAction): string {
    switch (action.type) {
        case 'read_file': return `read_file(${action.path})`;
        case 'search_code': return `search_code("${action.pattern}")`;
        case 'trace_flow': return `trace_flow(${action.filePath})`;
        case 'trace_flow_cross_file': return `trace_flow_cross_file(${action.filePath})`;
        case 'check_guard': return `check_guard(${action.guardName})`;
        case 'check_policy': return `check_policy(${action.filePath})`;
        case 'list_files': return `list_files(${(action as any).path || 'root'})`;
        case 'call_graph': return `call_graph(${(action as any).filePath})`;
        case 'git_blame': return `git_blame(${(action as any).filePath})`;
        case 'git_history': return `git_history(${(action as any).filePath || 'repo'})`;
        case 'git_diff': return `git_diff(${(action as any).baseRef}..${(action as any).headRef || 'HEAD'})`;
        case 'check_dependencies': return 'check_dependencies';
        case 'read_config': return `read_config(${(action as any).configKind || 'all'})`;
        case 'run_tests': return `run_tests(${(action as any).mode}${(action as any).testFiles?.length ? ':' + (action as any).testFiles.length + ' files' : ''})`;
        case 'finish': return 'finish';
        case 'system_event': return `system_event(${(action as any).eventType})`;
    }
}

// Local type alias to avoid importing from api/types (which uses a different
// AgentScanStepResponse shape — the one here is the same as agentScanProtocol).
type AgentStepResponse = AgentScanStepResponse;

const STEP_IN_PROGRESS_RETRY_DELAYS_MS = [5_000, 15_000, 30_000];

async function postStepWithLeaseRetry(client: ApiClient, stepReq: unknown, signal: AbortSignal | undefined, stepNumber: number): Promise<AgentStepResponse> {
    for (let attempt = 0; ; attempt++) {
        try {
            return await client.postJson<AgentStepResponse>('/agent/scan/step', stepReq, signal);
        } catch (err) {
            const delay = STEP_IN_PROGRESS_RETRY_DELAYS_MS[attempt];
            if (!(err instanceof ApiClientError && err.status === 409 && err.apiCode === 'STEP_IN_PROGRESS') || delay === undefined) throw err;
            console.warn(`[Agent Scan Loop] Step ${stepNumber}: 409 STEP_IN_PROGRESS — waiting ${delay / 1000}s, then sending the same request again.`);
            await new Promise(resolve => setTimeout(resolve, delay));
        }
    }
}
