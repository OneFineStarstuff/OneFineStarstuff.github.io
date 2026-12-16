import { REGIMES } from '../data/regimes';
import { Role } from '../types/gien';

export default function ComplianceMatrixTable({ role }: { role: Role }) {
  return (
    <div className="space-y-3">
      <p className="text-sm text-slate-700 dark:text-slate-200">
        DEMONSTRATION DATA. This reference table is not a legal applicability assessment, control test,
        evidence of enforcement, certification, or regulator acceptance. Check each linked primary source
        and complete the deployment-specific review before relying on a mapping.
      </p>
      <p className="text-sm text-slate-700 dark:text-slate-200">
        This page is a reference catalog ({REGIMES.length} entries), not the control crosswalk. The narrower
        <code> compliance/crosswalk.yaml </code> lists selected control hypotheses; omission means no mapping
        is asserted, not that a regime is inapplicable.
      </p>
      <div className="overflow-x-auto">
        <table className="w-full text-sm border-collapse">
          <caption className="sr-only">Illustrative governance framework references and deployment-specific review gaps</caption>
          <thead>
            <tr className="text-left border-b border-slate-300 dark:border-slate-600">
              <th scope="col" className="py-2 pr-3">Instrument</th>
              <th scope="col" className="py-2 pr-3">Classification</th>
              <th scope="col" className="py-2 pr-3">Primary sources and provisions</th>
              <th scope="col" className="py-2 pr-3">Applicability / limitations</th>
              <th scope="col" className="py-2 pr-3">Review owner</th>
              <th scope="col" className="py-2 pr-3">Review state</th>
            </tr>
          </thead>
          <tbody>
            {REGIMES.map((regime) => (
              <tr key={regime.name} className="border-b border-slate-200 dark:border-slate-700 align-top">
                <th scope="row" className="py-2 pr-3 text-left font-medium">{regime.name}</th>
                <td className="py-2 pr-3">{regime.kind}</td>
                <td className="py-2 pr-3">
                  <ul className="space-y-1">
                    {regime.sourceUrls.length > 0 ? regime.sourceUrls.map((url, index) => (
                      <li key={url}>
                        <a className="underline underline-offset-2" href={url} target="_blank" rel="noreferrer">
                          {regime.sourceTitle} [{index + 1}]
                        </a>
                      </li>
                    )) : <li>No external source claimed</li>}
                  </ul>
                  <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">{regime.sourceVersion}</p>
                  <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">{regime.provisions}</p>
                </td>
                <td className="py-2 pr-3 text-slate-700 dark:text-slate-200">
                  <p>{regime.scopeNote}</p>
                  {role !== 'supervisor' && <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{regime.mappingRationale}</p>}
                </td>
                <td className="py-2 pr-3">{regime.mappingOwner}</td>
                <td className="py-2 pr-3">
                  <p>{regime.mappingStatus}</p>
                  <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">Policy: {regime.policyStatus}</p>
                  <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">Reviewed {regime.reviewedAt}; due {regime.reviewDue}</p>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="text-xs text-slate-500 dark:text-slate-400">
        No row is marked compliant, OSCAL-validated, or policy-enforced. External sources were checked on
        2026-12-13; legal/compliance ownership and scope-specific approval remain outstanding.
      </p>
    </div>
  );
}
