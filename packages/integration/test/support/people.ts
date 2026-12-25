/**
 * People at real browsers: headless Chromium from Playwright, each with its own profile
 * and a virtual platform authenticator (a passkey store with user verification, like
 * Touch ID). The dashboard runs real WebAuthn ceremonies against it.
 */
import { chromium, type Browser, type BrowserContext, type Page } from "playwright-core";

export interface Person {
  readonly page: Page;
  readonly context: BrowserContext;
  /** Console errors and CSP violations seen by this person's browser. */
  readonly problems: string[];
}

export async function launchBrowser(): Promise<Browser> {
  return chromium.launch({ headless: true });
}

export async function person(browser: Browser): Promise<Person> {
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const problems: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error") problems.push(message.text());
  });
  page.on("pageerror", (error) => problems.push(error.message));
  // Accept confirm() dialogs: the Reject button asks "Reject this payment?" first.
  page.on("dialog", (dialog) => void dialog.accept());
  return { page, context, problems };
}
