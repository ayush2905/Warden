import {
  getCompatibilityFallbackHandlerDeployment,
  getProxyFactoryDeployment,
  getSafeL2SingletonDeployment,
} from "@safe-global/safe-deployments";
import { getAddress, type Address } from "viem";

export const SAFE_VERSION = "1.4.1";

export interface SafeContracts {
  readonly singleton: Address;
  readonly proxyFactory: Address;
  readonly fallbackHandler: Address;
}

type Lookup = (filter: { version: string; network: string }) =>
  | { networkAddresses: Record<string, string | string[]>; deployments: Record<string, { address: string } | undefined> }
  | undefined;

/**
 * Canonical Safe v1.4.1 addresses for a chain, from Safe's official
 * @safe-global/safe-deployments registry. Throws if the chain isn't listed or
 * doesn't use the canonical deployment.
 */
export function safeContracts(chainId: number): SafeContracts {
  const pick = (name: string, lookup: Lookup): Address => {
    const deployment = lookup({ version: SAFE_VERSION, network: String(chainId) });
    const onChain = deployment?.networkAddresses[String(chainId)];
    const canonical = deployment?.deployments["canonical"]?.address;
    // The registry gives one address or a list per chain; the canonical one must be among them.
    const listed: (string | undefined)[] = [onChain].flat();
    if (canonical === undefined || !listed.includes(canonical)) {
      throw new Error(`Safe ${SAFE_VERSION} ${name} has no canonical deployment on chain ${String(chainId)}`);
    }
    return getAddress(canonical);
  };
  return {
    singleton: pick("SafeL2 singleton", getSafeL2SingletonDeployment),
    proxyFactory: pick("proxy factory", getProxyFactoryDeployment),
    fallbackHandler: pick("fallback handler", getCompatibilityFallbackHandlerDeployment),
  };
}
