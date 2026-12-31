import { concat, encodeAbiParameters, encodeFunctionData, encodePacked, getContractAddress, keccak256, zeroAddress, type Address, type Hex } from "viem";
import { safeAbi, safeProxyFactoryAbi } from "./abis.js";
import type { SafeContracts } from "./deployments.js";

/** Everything that decides a new Safe's address: change any of it and the address changes. */
export interface SafeDeployment {
  readonly owners: readonly Address[];
  readonly threshold: number;
  readonly saltNonce: bigint;
}

/** The Safe's one-time setup: owners and threshold only. No module, no delegatecall, no payment. */
export function safeInitializer(contracts: SafeContracts, deployment: SafeDeployment): Hex {
  return encodeFunctionData({
    abi: safeAbi,
    functionName: "setup",
    args: [[...deployment.owners], BigInt(deployment.threshold), zeroAddress, "0x", contracts.fallbackHandler, zeroAddress, 0n, zeroAddress],
  });
}

/** Calldata for the proxy factory that deploys the Safe. */
export function encodeSafeDeployment(contracts: SafeContracts, deployment: SafeDeployment): Hex {
  return encodeFunctionData({
    abi: safeProxyFactoryAbi,
    functionName: "createProxyWithNonce",
    args: [contracts.singleton, safeInitializer(contracts, deployment), deployment.saltNonce],
  });
}

/**
 * The address the factory will deploy this Safe to (CREATE2). Knowing it beforehand means a
 * lost response can't leave us with a second Safe: we look at the address before sending again.
 * `creationCode` is the factory's own proxyCreationCode().
 */
export function predictSafeAddress(contracts: SafeContracts, deployment: SafeDeployment, creationCode: Hex): Address {
  const salt = keccak256(encodePacked(["bytes32", "uint256"], [keccak256(safeInitializer(contracts, deployment)), deployment.saltNonce]));
  return getContractAddress({
    opcode: "CREATE2",
    from: contracts.proxyFactory,
    salt,
    bytecode: concat([creationCode, encodeAbiParameters([{ type: "uint256" }], [BigInt(contracts.singleton)])]),
  });
}
