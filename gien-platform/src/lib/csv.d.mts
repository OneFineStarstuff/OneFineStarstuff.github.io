export type CsvCell = string | number | boolean | null | undefined;

export declare function toCsv(
  rows: readonly Readonly<Record<string, CsvCell>>[],
): string;
