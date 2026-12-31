import { decodeFunctionData, hashTypedData, zeroAddress, type TypedDataDefinition } from "viem";
import { describe, expect, it } from "vitest";
import {
  encodeSafeDeployment,
  keyProofJson,
  keyProofTypedData,
  predictSafeAddress,
  safeAbi,
  safeContracts,
  safeInitializer,
  safeProxyFactoryAbi,
  verifyKeyProof,
  type KeyRole,
  type OnboardingTerms,
} from "../src/index.js";
import { privateKeyToAccount } from "viem/accounts";
import { CHAIN_ID, OTHER_SAFE, SAFE, agent, testKey } from "./fixtures.js";

const backup = privateKeyToAccount(testKey("backup-proof"));
const engine = privateKeyToAccount(testKey("engine-proof"));
const terms: OnboardingTerms = {
  chainId: CHAIN_ID,
  safe: SAFE,
  onboardingId: "ob_1",
  tenantId: "tenant-acme",
  agentId: "agent-1",
  agentAddress: agent.address,
  backupAddress: backup.address,
  engineAddress: engine.address,
  expiresAtMs: 1_800_000_000_000n,
};
const sign = (t: OnboardingTerms, role: KeyRole, signer = role === "agent" ? agent : backup) => signer.signTypedData(keyProofTypedData(t, role));

describe("key proofs", () => {
  it("accept each role's own key over exactly these terms", async () => {
    expect(await verifyKeyProof(terms, "agent", await sign(terms, "agent"))).toBe(true);
    expect(await verifyKeyProof(terms, "backup", await sign(terms, "backup"))).toBe(true);
  });

  it("refuse another key, the other role's message, and malformed signatures", async () => {
    expect(await verifyKeyProof(terms, "backup", await sign(terms, "backup", agent))).toBe(false);
    expect(await verifyKeyProof(terms, "backup", await sign(terms, "agent", backup))).toBe(false);
    for (const bad of ["", "0x", "hello", `0x${"00".repeat(65)}`, `0x${"ff".repeat(65)}`, `0x${"11".repeat(64)}`]) {
      expect(await verifyKeyProof(terms, "agent", bad), bad).toBe(false);
    }
  });

  const changes: Partial<OnboardingTerms>[] = [
    { chainId: 8453 },
    { safe: OTHER_SAFE },
    { onboardingId: "ob_2" },
    { tenantId: "tenant-evil" },
    { agentId: "agent-2" },
    { engineAddress: OTHER_SAFE },
    { agentAddress: OTHER_SAFE },
    { expiresAtMs: 1_800_000_000_001n },
  ];
  it.each(changes)("are useless once a term changes: %o", async (change) => {
    expect(await verifyKeyProof({ ...terms, ...change }, "backup", await sign(terms, "backup"))).toBe(false);
  });

  it("the JSON for wallets is the same message", () => {
    const parsed = JSON.parse(keyProofJson(terms, "backup")) as TypedDataDefinition & { types: Record<string, unknown> };
    expect(parsed.types).toHaveProperty("EIP712Domain");
    expect(hashTypedData(parsed)).toBe(hashTypedData(keyProofTypedData(terms, "backup")));
  });
});

describe("Safe deployment", () => {
  const contracts = safeContracts(CHAIN_ID);
  const deployment = { owners: [agent.address, engine.address, backup.address], threshold: 2, saltNonce: 42n };

  it("sets owners and threshold, and nothing that could move funds later", () => {
    const factory = decodeFunctionData({ abi: safeProxyFactoryAbi, data: encodeSafeDeployment(contracts, deployment) });
    expect(factory).toEqual({ functionName: "createProxyWithNonce", args: [contracts.singleton, safeInitializer(contracts, deployment), 42n] });
    const setup = decodeFunctionData({ abi: safeAbi, data: safeInitializer(contracts, deployment) });
    expect(setup).toEqual({
      functionName: "setup",
      args: [deployment.owners, 2n, zeroAddress, "0x", contracts.fallbackHandler, zeroAddress, 0n, zeroAddress],
    });
  });

  it("the address depends on every owner, the threshold and the salt", () => {
    const code = "0x6001" as const;
    const at = (d: Partial<typeof deployment>) => predictSafeAddress(contracts, { ...deployment, ...d }, code);
    const variants = [at({}), at({ saltNonce: 43n }), at({ threshold: 1 }), at({ owners: [agent.address, engine.address, OTHER_SAFE] })];
    expect(new Set(variants).size).toBe(4);
    expect(at({})).toBe(variants[0]);
  });
});
