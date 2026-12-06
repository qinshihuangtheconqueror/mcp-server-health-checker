/**
 * Narrow runtime contract between our code and the Apify SDK.
 * The `apify` package is NEVER imported statically (see main.ts); everything
 * else in src/ depends only on this interface, so it type-checks and unit-tests
 * without the SDK installed.
 */
export interface ApifyChargeResult {
  eventChargeLimitReached: boolean;
  /**
   * How many events the platform actually charged. When it is lower than the
   * requested count the user's limit was hit: the result must be withheld.
   * `undefined` is treated as "all charged" (only for adapters that cannot know).
   */
  chargedCount?: number;
}

export interface ApifyRuntimeAdapter {
  /** Run input (Apify key-value store INPUT or local JSON). */
  getInput(): Promise<unknown>;
  /** Append items to the default dataset. */
  pushData(items: unknown[]): Promise<void>;
  /** Report a billable Pay-Per-Event to the platform. */
  charge(eventName: string, count: number): Promise<ApifyChargeResult>;
  isStandby(): boolean;
  standbyPort(): number;
  /** Per-run spending cap configured by the Actor user, if any. */
  maxTotalChargeUsd(): number | undefined;
  exit(): Promise<void>;
}
