export type MonitorPlane = 'IN-PROCESS' | 'SUPERVISORY' | 'ON-DEMAND';

export interface MonitoringTask {
  id: string;
  name: string;
  plane: MonitorPlane;
  purpose: string;
  cadence: string;
  source: string;
  escalation: string;
}

/**
 * Register of every monitoring loop configured in the repository.
 * CONFIGURED behaviour only: no loop in this table is live in the sandbox,
 * and every telemetry value it would emit is simulated (DEMONSTRATION DATA).
 * See OMNI_SENTINEL_CONTINUOUS_MONITORING_TASKS.md for the full register.
 */
export const monitoringTasks: MonitoringTask[] = [
  {
    id: 'M1',
    name: 'Telemetry rule engine',
    plane: 'IN-PROCESS',
    purpose: 'Samples telemetry and resolves competing rule actions deterministically.',
    cadence: '100 ms default (--interval)',
    source: 'TelemetrySnapshot: resonance, routing entropy, parity gap, CPU, memory, latency',
    escalation: 'KILL_SWITCH > HALT > OVERRIDE > ALERT; HMAC-SHA256 audit entry per action',
  },
  {
    id: 'M2',
    name: 'G-SRI calculation',
    plane: 'IN-PROCESS',
    purpose: 'Keeps the aggregate systemic-risk index observable every cycle.',
    cadence: '1 s (hard-coded sleep)',
    source: 'Weighted simulated channels + latency penalty above 500 ms',
    escalation: 'THRESHOLD_EXCEEDED at 85.0; value and status appended to WORM batch',
  },
  {
    id: 'M3',
    name: 'TEE/TPM PCR attestation',
    plane: 'IN-PROCESS',
    purpose: 'Asserts the hardware root of trust matches the expected measured boot state.',
    cadence: '1 s (each monitor cycle)',
    source: 'Simulated TPM PCR quote (returns PCR_MATCH=TRUE)',
    escalation: 'PCR_MATCH=FALSE is a fail-closed halt condition',
  },
  {
    id: 'M4',
    name: 'WORM evidence append',
    plane: 'IN-PROCESS',
    purpose: 'Builds the audit trail continuously instead of reconstructing it later.',
    cadence: '1 s; batch flush at 10 entries',
    source: 'Composite status: G-SRI, attestation, telemetry snapshot',
    escalation: 'Append or flush failure means the evidence seal cannot be guaranteed',
  },
  {
    id: 'M5',
    name: 'WORM batch commit',
    plane: 'IN-PROCESS',
    purpose: 'Seals a SHA-384 batch root with Object Lock metadata.',
    cadence: 'Every 10 entries; safety commit every 300 cycles',
    source: 'Accumulated WORM batch',
    escalation: 'Commit failure opens an evidence gap for the dossier window',
  },
  {
    id: 'M6',
    name: 'Checkpoint log',
    plane: 'IN-PROCESS',
    purpose: 'Makes long-running loops reviewable in logs across the 24h window.',
    cadence: 'Every 60 cycles (60 s)',
    source: 'Current G-SRI and PCR status',
    escalation: 'Checkpoint silence beyond 2x interval indicates a possible loop hang',
  },
  {
    id: 'M7',
    name: 'SCP policy monitor',
    plane: 'IN-PROCESS',
    purpose: 'Detects single-score policy violations in the simulated scoring stream.',
    cadence: '0.5 s per data point',
    source: 'Simulated model_score stream',
    escalation: 'Score above 0.95 raises a policy-violation alert and escalates to HDL',
  },
  {
    id: 'M8',
    name: 'Perseus drift engine',
    plane: 'IN-PROCESS',
    purpose: 'Detects statistical drift or targeted manipulation in the scoring stream.',
    cadence: '0.5 s; 20-point moving window',
    source: 'Simulated model_score stream',
    escalation: 'Moving-average shift above 0.2 raises a PERSEUS anomaly alert',
  },
  {
    id: 'M9',
    name: 'Autonomous supervisory agents',
    plane: 'SUPERVISORY',
    purpose: 'Runs the performance, risk, compliance, governance, forecasting and ASI cycles.',
    cadence: '2 s / 8 s / 12 s / 15 s / 20 s / 10 s',
    source: 'Agent findings broadcast over the dashboard channel',
    escalation: 'Findings broadcast as AGENT_FINDING / ASI_SYNTHESIS events',
  },
  {
    id: 'M10',
    name: 'Token blacklist cleanup',
    plane: 'SUPERVISORY',
    purpose: 'Purges expired revoked tokens; exported but not started by any current entry point.',
    cadence: 'Every 1 h (3,600,000 ms)',
    source: 'blacklisted_tokens table',
    escalation: 'Cleanup failure is logged; the next hourly cycle retries',
  },
  {
    id: 'M11',
    name: 'Risk pulse refresh',
    plane: 'SUPERVISORY',
    purpose: 'Refreshes the context-risk readout in the embedded risk view.',
    cadence: 'Every 6 s',
    source: 'GET /api/risk/scores',
    escalation: 'Fetch failure shows "Risk: n/a" until the next tick',
  },
  {
    id: 'S1',
    name: 'G-SRI band monitor',
    plane: 'ON-DEMAND',
    purpose: 'Evaluates index readings against the shared band thresholds.',
    cadence: 'Per invocation (no scheduler)',
    source: 'webapp/src/data/bands.json plus supplied readings',
    escalation: 'Exit 0 GREEN / 1 AMBER / 2 RED / 3 configuration error',
  },
  {
    id: 'S2',
    name: 'Daily operational check',
    plane: 'ON-DEMAND',
    purpose: 'Validates dashboard, G-SRI, WORM Object Lock and PCR evidence as one pack.',
    cadence: 'Intended daily; run manually or from CI',
    source: 'Dashboard 2xx, signed G-SRI bundle, WORM commit evidence, TPM attestation',
    escalation: 'Any FAIL makes the overall status RED (fail-closed, exit 1)',
  },
  {
    id: 'S3',
    name: 'CI governance workflows',
    plane: 'ON-DEMAND',
    purpose: 'Re-validates governance artifacts and dossiers on change.',
    cadence: 'Push / pull request / manual dispatch',
    source: 'Repository artifacts, schemas and policies',
    escalation: 'Failed job blocks the pull request; no cron schedule exists today',
  },
];

export interface AlertLevel {
  level: 'GREEN' | 'EL-1' | 'ELEVATED' | 'RED';
  meaning: string;
  loopBehavior: string;
  remediation: string;
}

export const alertLadder: AlertLevel[] = [
  {
    level: 'GREEN',
    meaning: 'All monitored indicators within configured thresholds',
    loopBehavior: 'Continue at baseline cadence',
    remediation: 'None; keep monitoring',
  },
  {
    level: 'EL-1',
    meaning: 'Early-warning band entered',
    loopBehavior: 'Continue loop; record excursion in the WORM batch',
    remediation: 'Notify the duty governance engineer and annotate the next dossier window',
  },
  {
    level: 'ELEVATED',
    meaning: 'Elevated band or degraded control evidence',
    loopBehavior: 'Promotion gates freeze (fail-closed)',
    remediation: 'Open a supervisory incident and replay the Digital Twin panels',
  },
  {
    level: 'RED',
    meaning: 'Intervention threshold, attestation failure or WORM seal failure',
    loopBehavior: 'Halt the loop and block deployments',
    remediation: 'Emergency-stop broadcast, crisis quorum page, seal the incident window',
  },
];

export const monitoringGaps: string[] = [
  'No workflow declares a cron schedule: every "daily" check runs only on push, pull request or manual dispatch.',
  'The WORM signature is an HMAC-SHA512 placeholder, and batches are written to local files rather than S3 Object Lock.',
  'The G-SRI inputs are randomised and the PCR check returns a constant TRUE; both are simulated placeholders.',
  'The 24h monitor has no watchdog and no alerting engine; monitor.pid is stale, so no loop is currently supervised.',
];
