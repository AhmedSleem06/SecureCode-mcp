export const REDTEAM_FIRST_ROUND_MIN_REMAINING = 0.1;
export const REDTEAM_LATER_ROUNDS_MAX_USED = 0.75;

export function redteamBudgetFraction(input: {
    costSpentUsd: number;
    costCapUsd: number;
    creditsUsed?: number;
    maxCredits?: number;
}): number {
    const perCreditCap = input.creditsUsed && input.creditsUsed > 0 ? input.costCapUsd / input.creditsUsed : 0;
    const reachableCap = perCreditCap > 0 && input.maxCredits && input.maxCredits > input.creditsUsed!
        ? perCreditCap * input.maxCredits
        : input.costCapUsd;
    return reachableCap > 0 ? input.costSpentUsd / reachableCap : 0;
}

export function shouldRunRedteam(input: {
    hasGrid: boolean;
    redteamDone: boolean;
    rounds: number;
    maxRounds: number;
    budgetFraction: number;
}): { run: boolean; stopReason?: 'budget' | 'round-limit' } {
    if (!input.hasGrid || input.redteamDone) return { run: false };
    if (input.rounds >= input.maxRounds) return { run: false, stopReason: 'round-limit' };
    const limit = input.rounds === 0
        ? 1 - REDTEAM_FIRST_ROUND_MIN_REMAINING
        : REDTEAM_LATER_ROUNDS_MAX_USED;
    return input.budgetFraction < limit
        ? { run: true }
        : { run: false, stopReason: 'budget' };
}
