export default function Page() {
  return (
    <main>
      <h1>LedgerProof x402 Verifier (proxy)</h1>
      <p>
        Pay-per-call accounting verification: POST /api/verify-ledger,
        $0.50 USDC on Base per verified batch via x402. Unpaid calls
        return a 402 challenge; paid calls settle through the LedgerProof
        sidecar. Health: GET /api/health.
      </p>
    </main>
  );
}
