import type { Rule } from "../types.js";
import { resultFor } from "./result.js";

const r = resultFor("supported-asset");

/**
 * Only allowlisted (chain, token) pairs may move (D5). A token with the right
 * symbol but a different contract address, or the right address on the wrong
 * chain, is rejected.
 */
export const supportedAssetRule: Rule = {
  id: "supported-asset",
  evaluate({ input, config }) {
    const { chainId, token } = input.proposal;
    const asset = config.assets.find((a) => a.chainId === chainId && a.token === token);
    if (asset === undefined) {
      return r.reject("UNSUPPORTED_ASSET", `Token ${token} on chain ${String(chainId)} is not an allowed asset.`);
    }
    return r.pass("ASSET_SUPPORTED", `${asset.symbol} on chain ${String(chainId)} is allowed.`);
  },
};
