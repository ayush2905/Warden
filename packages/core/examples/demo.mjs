// L0 demo: Acme's treasury agent asks to pay invoices; the engine decides.
// Run from the repo root with: pnpm demo
//
// All addresses below are FAKE placeholders generated for the demo.
// They are not real USDC contracts or real wallets.
import { createEngine } from "../dist/index.js";

const fake = (n) => `0x${n.toString(16).padStart(40, "0")}`;
const USDC = (whole) => (BigInt(whole) * 1_000_000n).toString();
const fmt = (base) => `${(Number(BigInt(base) / 10_000n) / 100).toLocaleString("en-US")} USDC`;

const TEST_USDC = fake(0xa11ce);
const SUPPLIERS = { "Northwind Logistics": fake(0xa), "Contoso Cloud": fake(0xb) };
const STRANGER = fake(0xbad);
const NOW = Date.UTC(2026, 10, 23, 9, 0, 0);

const engine = createEngine({
  config: {
    version: "demo-config-1",
    assets: [{ chainId: 84532, token: TEST_USDC, symbol: "USDC", decimals: 6 }],
    screeningMaxAgeMs: 5 * 60_000,
    maxIntentTtlMs: 15 * 60_000,
  },
});

const policy = {
  tenantId: "tenant-acme",
  agentId: "agent-treasury-1",
  policyId: "policy-acme-treasury",
  version: 3,
  perTxCap: USDC(50_000),
  rolling24hCap: USDC(100_000),
  approvalThreshold: USDC(10_000),
  holdTtlMs: 24 * 60 * 60_000,
  whitelist: Object.values(SUPPLIERS),
};

function intent({ id, to, amount, committed = "0", status = "clear", now = NOW, approval = null, kind = "erc20_transfer" }) {
  return {
    tenantId: "tenant-acme",
    agentId: "agent-treasury-1",
    intentId: id,
    initiatorId: "agent-treasury-1",
    now,
    submittedAt: NOW,
    intentExpiresAt: NOW + 5 * 60_000,
    proposal: { kind, chainId: 84532, token: TEST_USDC, to, amount },
    rolling24hCommitted: committed,
    screening: { address: to, status, provider: "trm-sanctions", checkedAt: now - 2_000 },
    approval,
  };
}

const later = NOW + 2 * 60 * 60_000;
const scenarios = [
  ["1. Pay Northwind 4,200 USDC", intent({ id: "inv-1001", to: SUPPLIERS["Northwind Logistics"], amount: USDC(4_200) })],
  ["2. Pay Contoso 18,000 USDC", intent({ id: "inv-1002", to: SUPPLIERS["Contoso Cloud"], amount: USDC(18_000) })],
  [
    "2b. ...Alice approves it 2h later",
    intent({
      id: "inv-1002",
      to: SUPPLIERS["Contoso Cloud"],
      amount: USDC(18_000),
      now: later,
      approval: { intentId: "inv-1002", approverId: "user-alice", approvedAt: later },
    }),
  ],
  ["3. Pay an unknown address", intent({ id: "inv-1003", to: STRANGER, amount: USDC(900) })],
  [
    "4. Pay Northwind, now sanctioned",
    intent({ id: "inv-1004", to: SUPPLIERS["Northwind Logistics"], amount: USDC(500), status: "sanctioned" }),
  ],
  [
    "5. Poisoned invoice: 50,001 USDC",
    intent({ id: "inv-1005", to: STRANGER, amount: (BigInt(USDC(50_000)) + 1n).toString() }),
  ],
  [
    "6. Hacked agent asks for 'approve'",
    intent({ id: "inv-1006", to: STRANGER, amount: USDC(1), kind: "erc20_approve" }),
  ],
  [
    "7. Split payment over daily cap",
    intent({ id: "inv-1007", to: SUPPLIERS["Contoso Cloud"], amount: USDC(9_999), committed: USDC(95_000) }),
  ],
];

const ICON = { approve: "APPROVE", hold: "HOLD   ", reject: "REJECT " };
console.log(`\nAcme Payments | policy ${policy.policyId} v${policy.version} | cap ${fmt(policy.perTxCap)}/tx, ${fmt(policy.rolling24hCap)}/24h, approval above ${fmt(policy.approvalThreshold)}\n`);
for (const [label, input] of scenarios) {
  const d = engine.decide(input, policy);
  const why = d.reasons.length === 0 ? "all checks passed" : d.reasons.map((r) => r.code).join(", ");
  console.log(`${ICON[d.outcome]}  ${label.padEnd(38)} ${why}`);
}

const replay = engine.decide(scenarios[0][1], policy);
const again = engine.decide(structuredClone(scenarios[0][1]), structuredClone(policy));
console.log(`\nReplay check: same input -> same fingerprint? ${replay.fingerprint === again.fingerprint ? "yes" : "NO"} (${replay.fingerprint.slice(0, 16)}...)\n`);
