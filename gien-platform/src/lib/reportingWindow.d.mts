export interface ReportingWindow {
  id: string;
  startAt: string;
  endAt: string;
  generatedAt: string;
  timezone: 'UTC';
}

export declare function createUtcDailyReportingWindow(input: {
  endAt: string;
  generatedAt: string;
}): Readonly<ReportingWindow>;
