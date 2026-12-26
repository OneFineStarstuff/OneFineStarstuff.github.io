export type FrameworkFamily =
  | 'ai'
  | 'financial'
  | 'operational'
  | 'privacy'
  | 'fictional';

export declare function filterFrameworkFixtures<T extends { family: FrameworkFamily }>(
  frameworks: readonly T[],
  family?: 'all' | FrameworkFamily,
): T[];
