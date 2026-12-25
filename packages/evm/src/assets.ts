import type { Asset } from "@agent-compliance/core";
import { getAddress, type Address } from "viem";

export const CHAIN = {
  ETHEREUM: 1,
  BASE: 8453,
  ETHEREUM_SEPOLIA: 11155111,
  BASE_SEPOLIA: 84532,
} as const;

/**
 * USDC token contracts, copied from Circle's official list (D6):
 * https://developers.circle.com/stablecoins/usdc-contract-addresses (retrieved 2026-11-24).
 * Never edit these from memory or a third-party source. The integration suite checks
 * the Base Sepolia entry on-chain (symbol "USDC", 6 decimals).
 */
const USDC_ADDRESSES: Readonly<Record<number, Address>> = {
  [CHAIN.ETHEREUM]: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
  [CHAIN.BASE]: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  [CHAIN.ETHEREUM_SEPOLIA]: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238",
  [CHAIN.BASE_SEPOLIA]: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
};

export const USDC_DECIMALS = 6;

/** The checksummed USDC address on a chain. Throws for chains we don't support. */
export function usdcAddress(chainId: number): Address {
  const address = USDC_ADDRESSES[chainId];
  if (address === undefined) throw new Error(`No USDC address configured for chain ${String(chainId)}`);
  // getAddress throws if the checksum were ever corrupted.
  return getAddress(address);
}

/** USDC as an engine-config asset (lowercase, as the core engine expects). */
export function usdcAsset(chainId: number): Asset {
  return {
    chainId,
    token: usdcAddress(chainId).toLowerCase() as Address,
    symbol: "USDC",
    decimals: USDC_DECIMALS,
  };
}

export function supportedUsdcChains(): number[] {
  return Object.keys(USDC_ADDRESSES).map(Number);
}
