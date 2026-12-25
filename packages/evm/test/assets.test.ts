import { describe, expect, it } from "vitest";
import { CHAIN, safeContracts, supportedUsdcChains, usdcAddress, usdcAsset } from "../src/index.js";

describe("USDC addresses (from Circle's official list)", () => {
  it("are pinned for the four planned chains, checksummed exactly as Circle publishes them", () => {
    expect(usdcAddress(CHAIN.ETHEREUM)).toBe("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
    expect(usdcAddress(CHAIN.BASE)).toBe("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    expect(usdcAddress(CHAIN.ETHEREUM_SEPOLIA)).toBe("0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238");
    expect(usdcAddress(CHAIN.BASE_SEPOLIA)).toBe("0x036CbD53842c5426634e7929541eC2318f3dCF7e");
    expect(supportedUsdcChains().sort((a, b) => a - b)).toEqual([1, 8453, 84532, 11155111]);
  });

  it("refuses unknown chains instead of guessing", () => {
    expect(() => usdcAddress(137)).toThrow(/No USDC address/);
  });

  it("produces a lowercase engine asset with 6 decimals", () => {
    expect(usdcAsset(CHAIN.BASE_SEPOLIA)).toEqual({
      chainId: 84532,
      token: "0x036cbd53842c5426634e7929541ec2318f3dcf7e",
      symbol: "USDC",
      decimals: 6,
    });
  });
});

describe("Safe v1.4.1 deployments (from @safe-global/safe-deployments)", () => {
  it("resolves the canonical contracts on Base Sepolia", () => {
    expect(safeContracts(CHAIN.BASE_SEPOLIA)).toEqual({
      singleton: "0x29fcB43b46531BcA003ddC8FCB67FFE91900C762",
      proxyFactory: "0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67",
      fallbackHandler: "0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99",
    });
  });

  it("refuses a chain with no deployment", () => {
    // 987654321987 is verified absent from the registry. (999999999 looks fake but is Zora Sepolia.)
    expect(() => safeContracts(987_654_321_987)).toThrow(/no canonical deployment/);
  });
});
