import { Page, Card } from '../components/ui';
import { AttestationHeatmap, MerkleChainVisualizer } from '../components/charts';
import { attestationNodes } from '../data';

export default function ZeroTrustAttestation() {
  const fixtureMarkedValid = attestationNodes.filter(node => node.valid).length;
  const byAlgo = attestationNodes.reduce<Record<string, number>>((acc, node) => {
    acc[node.algorithm] = (acc[node.algorithm] || 0) + 1;
    return acc;
  }, {});

  return (
    <Page
      title="Zero Trust & Attestation"
      subtitle="Simulated TEE/TPM/vTPM, PQC, zkML, and Kubernetes/GitOps examples — no attestation verifier or operational telemetry is connected"
    >
      <div className="rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs leading-relaxed text-amber-950 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
        <strong>SIMULATED ATTESTATION FIXTURES.</strong> Node markers, algorithm counts, pipeline values, timestamps, and tree topology are illustrative. No hardware quote, signed receipt, proof, cryptographic root, service heartbeat, or independent verification result is present.
      </div>

      <div className="grid md:grid-cols-2 gap-4">
        <Card title={`Attestation marker fixtures — ${fixtureMarkedValid}/${attestationNodes.length} marked VALID`}>
          <AttestationHeatmap nodes={attestationNodes} />
          <p className="mt-2 text-xs text-slate-500">VALID means only that a bundled synthetic fixture has its boolean marker set. It does not indicate measured PCR_MATCH or verified hardware attestation.</p>
        </Card>
        <Card title="Illustrative algorithm mix — fixture counts only">
          <div className="space-y-2">
            {Object.entries(byAlgo).map(([alg, count]) => (
              <div key={alg} className="flex justify-between text-sm">
                <span className="font-mono">{alg}</span>
                <span>{count} ({((count / attestationNodes.length) * 100).toFixed(0)}%)</span>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <Card title="Illustrative binary hash-tree shape — not a computed Merkle-DAG">
        <MerkleChainVisualizer leaves={8} />
        <p className="text-xs text-slate-500 text-center">Node labels and topology are synthetic placeholders. No input records were hashed and no root, inclusion proof, consistency proof, or signature was generated or validated.</p>
      </Card>

      <div className="grid md:grid-cols-2 gap-4">
        <Card title="zkML pipeline — sample fixture metrics">
          <ul className="space-y-2 text-sm">
            <li className="flex justify-between"><span>Sample proof count (window unassigned)</span><span className="font-mono">1,902</span></li>
            <li className="flex justify-between"><span>Fixture acceptance ratio</span><span className="font-mono">100.0%</span></li>
            <li className="flex justify-between"><span>Fixture p99 latency / illustrative SLO</span><span className="font-mono">3.8s / 8s</span></li>
            <li className="flex justify-between"><span>Fixture fairness delta / reference limit</span><span className="font-mono">0.03 / 0.05</span></li>
            <li className="flex justify-between"><span>Sample vkFMv3 proportion</span><span className="font-mono">100%</span></li>
          </ul>
        </Card>
        <Card title="Kubernetes/GitOps — sample fixture metrics">
          <ul className="space-y-2 text-sm">
            <li className="flex justify-between"><span>Sample cluster reconciliation ratio</span><span className="font-mono">100%</span></li>
            <li className="flex justify-between"><span>Sample admission-denial count</span><span className="font-mono">0</span></li>
            <li className="flex justify-between"><span>Sample policy-violation count</span><span className="font-mono">0</span></li>
            <li className="flex justify-between"><span>Sample heartbeat timestamp</span><span className="font-mono">08:59:59 UTC</span></li>
          </ul>
        </Card>
      </div>
    </Page>
  );
}
