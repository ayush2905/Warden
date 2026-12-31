/** A browser wallet holding one key: a minimal `window.ethereum`, like MetaMask's, that signs typed data. */
import type { Page } from "playwright-core";
import type { TypedDataDefinition } from "viem";
import type { PrivateKeyAccount } from "viem/accounts";

export async function installWallet(page: Page, account: PrivateKeyAccount): Promise<void> {
  await page.exposeFunction("testWalletRequest", async (method: string, params: unknown[] = []) => {
    if (method === "eth_requestAccounts") return [account.address];
    if (method === "wallet_switchEthereumChain") return null;
    if (method === "eth_signTypedData_v4") return account.signTypedData(JSON.parse(params[1] as string) as TypedDataDefinition);
    throw new Error(`The test wallet can't do ${method}`);
  });
  await page.addInitScript(`window.ethereum = { request: ({ method, params }) => window.testWalletRequest(method, params) };`);
}
