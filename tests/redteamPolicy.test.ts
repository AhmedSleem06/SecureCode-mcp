import { describe, it, expect } from 'vitest';
import { shouldRunRedteam, REDTEAM_FIRST_ROUND_MIN_REMAINING, REDTEAM_LATER_ROUNDS_MAX_USED } from '../src/assurance/redteamPolicy';

describe('shouldRunRedteam', () => {
    it('round 0 at 80% budget used → run (new: depends cells no longer block)', () => {
        const result = shouldRunRedteam({ hasGrid: true, redteamDone: false, rounds: 0, maxRounds: 4, budgetFraction: 0.80 });
        expect(result.run).toBe(true);
    });

    it('round 0 at 95% budget used → budget stop', () => {
        const result = shouldRunRedteam({ hasGrid: true, redteamDone: false, rounds: 0, maxRounds: 4, budgetFraction: 0.95 });
        expect(result.run).toBe(false);
        expect(result.stopReason).toBe('budget');
    });

    it('round 1 at 80% budget used → budget stop (later rounds use 75% limit)', () => {
        const result = shouldRunRedteam({ hasGrid: true, redteamDone: false, rounds: 1, maxRounds: 4, budgetFraction: 0.80 });
        expect(result.run).toBe(false);
        expect(result.stopReason).toBe('budget');
    });

    it('round 1 at 50% budget used → run (correct behaviour still passes: same as today when everything is closed)', () => {
        const result = shouldRunRedteam({ hasGrid: true, redteamDone: false, rounds: 1, maxRounds: 4, budgetFraction: 0.50 });
        expect(result.run).toBe(true);
    });

    it('rounds 4 of 4 → round-limit', () => {
        const result = shouldRunRedteam({ hasGrid: true, redteamDone: false, rounds: 4, maxRounds: 4, budgetFraction: 0.10 });
        expect(result.run).toBe(false);
        expect(result.stopReason).toBe('round-limit');
    });

    it('redteamDone → no run', () => {
        const result = shouldRunRedteam({ hasGrid: true, redteamDone: true, rounds: 0, maxRounds: 4, budgetFraction: 0.10 });
        expect(result.run).toBe(false);
    });

    it('no grid → no run', () => {
        const result = shouldRunRedteam({ hasGrid: false, redteamDone: false, rounds: 0, maxRounds: 4, budgetFraction: 0.10 });
        expect(result.run).toBe(false);
    });

    it('exports the expected constants', () => {
        expect(REDTEAM_FIRST_ROUND_MIN_REMAINING).toBe(0.1);
        expect(REDTEAM_LATER_ROUNDS_MAX_USED).toBe(0.75);
    });

    it('round 0 at exactly 90% (the threshold) → budget stop', () => {
        const result = shouldRunRedteam({ hasGrid: true, redteamDone: false, rounds: 0, maxRounds: 4, budgetFraction: 0.90 });
        expect(result.run).toBe(false);
        expect(result.stopReason).toBe('budget');
    });

    it('round 0 at 89% → run', () => {
        const result = shouldRunRedteam({ hasGrid: true, redteamDone: false, rounds: 0, maxRounds: 4, budgetFraction: 0.89 });
        expect(result.run).toBe(true);
    });
});
