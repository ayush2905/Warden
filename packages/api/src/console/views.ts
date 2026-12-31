import { formatUnits } from "viem";
import { html } from "hono/html";
import type { AuditEntry, ChainVerification } from "../audit.js";
import type { SanctionsStatus } from "../sanctions-list.js";
import type { IntentView } from "../service.js";
import type { MemberRow, Session } from "./identity.js";
import { proofMessage, type OnboardingRow } from "./onboarding.js";
import type { PolicyChangeRow, PolicyChanges } from "./policy-changes.js";

/**
 * Server-rendered pages. `html` escapes every interpolated value, attributes included,
 * so data from agents and members can't inject markup. Never use `raw` here.
 */
export type Html = ReturnType<typeof html>;

export const USDC_DECIMALS = 6;

export function when(ms: number | string | null): string {
  if (ms === null) return "—";
  return `${new Date(Number(ms)).toISOString().slice(0, 19).replace("T", " ")} UTC`;
}

export function usdc(base: string | bigint): string {
  return `${Number(formatUnits(BigInt(base), USDC_DECIMALS)).toLocaleString("en-US", { maximumFractionDigits: USDC_DECIMALS })} USDC`;
}

const badge = (status: string) => html`<span class="badge ${status}">${status.replaceAll("_", " ")}</span>`;

const NAV = [
  ["approvals", "Approvals"],
  ["transactions", "Transactions"],
  ["agents", "Agents"],
  ["policies", "Policies"],
  ["members", "Members"],
  ["notifications", "Notifications"],
  ["audit", "Audit log"],
] as const;

/** A form that needs a fresh passkey check (D34). The script fills `assertion`. */
const stepUpForm = (action: string, label: string, fields: Html = html``, cls = "primary") => html`<form class="inline" method="post" action="${action}" data-step-up>
  ${fields}<input type="hidden" name="assertion" value="" />
  <button type="submit" class="${cls}">${label}</button>
</form>`;

export function page(options: { title: string; session: Session | null; current?: string; flash?: string | null; body: Html }): Html {
  const { session } = options;
  return html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${options.title} · Warden</title>
<link rel="stylesheet" href="/dashboard/assets/app.css" />
<script src="/dashboard/assets/app.js" defer></script>
</head>
<body>
<header>
  <span class="brand">Warden</span>
  ${session === null
    ? ""
    : html`<nav>${NAV.map(([id, label]) => html`<a href="/dashboard/${id}"${id === options.current ? html` aria-current="page"` : ""}>${label}</a>`)}</nav>
  <span class="who"><span>${session.name} · ${session.tenantName} · ${session.roles.join(", ")}</span>
    <form class="inline" method="post" action="/dashboard/logout"><button type="submit">Sign out</button></form></span>`}
</header>
<main>
<div id="error" class="error" role="alert" hidden></div>
${options.flash == null ? "" : html`<div class="flash" role="status">${options.flash}</div>`}
${options.body}
</main>
</body>
</html>`;
}

export function errorPage(session: Session | null, status: number, message: string): Html {
  return page({ title: "Error", session, body: html`<h1>Something went wrong</h1><div class="error">${message}</div><p class="muted">HTTP ${status}. <a href="/dashboard">Back to the dashboard</a></p>` });
}

export function loginPage(): Html {
  return page({
    title: "Sign in",
    session: null,
    body: html`<div class="center card">
  <h1>Sign in</h1>
  <p class="muted">Use the passkey you created from your invitation.</p>
  <button id="login-passkey" class="primary" type="button">Sign in with passkey</button>
</div>`,
  });
}

export function invitePage(info: { tenantName: string; email: string; name: string; roles: readonly string[] }): Html {
  return page({
    title: "Join",
    session: null,
    body: html`<div class="center card">
  <h1>Join ${info.tenantName}</h1>
  <p>${info.name} · <span class="mono">${info.email}</span><br /><span class="muted">${info.roles.join(", ")}</span></p>
  <p class="muted">Create a passkey on this device. You'll use it to sign in and to confirm every approval.</p>
  <button id="register-passkey" class="primary" type="button">Create passkey</button>
</div>`,
  });
}

export function approvalsPage(session: Session, holds: readonly (IntentView & { expiresAt: number | null })[], flash: string | null): Html {
  const canApprove = session.roles.includes("approver");
  const rows = holds.map(
    (h) => html`<tr>
  <td><a href="/dashboard/transactions/${h.intentId}" class="mono">${h.intentId}</a><br /><span class="muted">${h.agentId}</span></td>
  <td><strong>${usdc(h.amount)}</strong><br /><span class="mono">${h.to}</span></td>
  <td>${h.decision.reasons.map((r) => html`<div>${r.message}</div>`)}</td>
  <td>${when(h.submittedAt)}<br /><span class="muted">expires ${when(h.expiresAt)}</span></td>
  <td>${canApprove
    ? html`<div class="actions">${stepUpForm(`/dashboard/approvals/${h.intentId}/approve`, "Approve with passkey")}
      <form class="inline" method="post" action="/dashboard/approvals/${h.intentId}/reject" data-confirm="Reject this payment?"><button type="submit" class="danger">Reject</button></form></div>`
    : html`<span class="muted">Approvers only</span>`}</td>
</tr>`,
  );
  return page({
    title: "Approvals",
    session,
    current: "approvals",
    flash,
    body: html`<h1>Approval queue</h1>
<p class="muted">Payments the policy held for a human. Approving re-runs every check with fresh data; it only clears the approval threshold, never a limit, the whitelist or screening.</p>
${holds.length === 0 ? html`<div class="card muted">Nothing waiting for approval.</div>` : html`<table><thead><tr><th>Intent</th><th>Payment</th><th>Why held</th><th>Submitted</th><th></th></tr></thead><tbody>${rows}</tbody></table>`}`,
  });
}

/** Which sanctions list payments are checked against, and whether it is current. */
function sanctionsNote(s: SanctionsStatus): Html {
  if (!s.fresh) return html`<div class="error">Sanctions screening is unavailable: our copy of the OFAC list is missing or over 24 hours old. Payments are held until it is refreshed. Last check: ${when(s.checkedAt)}.</div>`;
  return html`<p class="muted">Every payment is screened against the OFAC SDN list published ${s.published} (${s.addresses} EVM addresses, checked ${when(s.checkedAt)}).</p>`;
}

export function transactionsPage(session: Session, intents: readonly IntentView[], sanctions: SanctionsStatus): Html {
  return page({
    title: "Transactions",
    session,
    current: "transactions",
    body: html`<h1>Transactions</h1>
${sanctionsNote(sanctions)}
${intents.length === 0
  ? html`<div class="card muted">No payment intents yet.</div>`
  : html`<table><thead><tr><th>Intent</th><th>Status</th><th>Payment</th><th>Decision</th><th>Submitted</th></tr></thead><tbody>
${intents.map(
  (i) => html`<tr>
  <td><a href="/dashboard/transactions/${i.intentId}" class="mono">${i.intentId}</a><br /><span class="muted">${i.agentId}</span></td>
  <td>${badge(i.status)}</td>
  <td>${usdc(i.amount)}<br /><span class="mono">${i.to}</span></td>
  <td>${i.decision.outcome}${i.decision.policyVersion === null ? "" : html` · policy v${i.decision.policyVersion}`}<br /><span class="muted">${i.decision.reasons.map((r) => r.code).join(", ")}</span></td>
  <td>${when(i.submittedAt)}</td>
</tr>`,
)}</tbody></table>`}`,
  });
}

export function transactionPage(session: Session, intent: IntentView, audit: readonly AuditEntry[], explorer: string | null): Html {
  const txLink = (hash: string) => (explorer === null ? html`<span class="mono">${hash}</span>` : html`<a class="mono" href="${explorer}/tx/${hash}" rel="noreferrer">${hash}</a>`);
  return page({
    title: intent.intentId,
    session,
    current: "transactions",
    body: html`<h1>Intent <span class="mono">${intent.intentId}</span> ${badge(intent.status)}</h1>
<div class="card"><dl>
  <dt>Agent</dt><dd>${intent.agentId}</dd>
  <dt>Pay</dt><dd>${usdc(intent.amount)} to <span class="mono">${intent.to}</span></dd>
  <dt>Submitted</dt><dd>${when(intent.submittedAt)}</dd>
  <dt>Decision</dt><dd>${intent.decision.outcome}${intent.decision.policyVersion === null ? "" : html` under policy v${intent.decision.policyVersion}`}
    ${intent.decision.reasons.map((r) => html`<div class="muted">${r.code}: ${r.message}</div>`)}</dd>
  <dt>Approval</dt><dd>${intent.approval === null ? "—" : html`${intent.approval.approverId} at ${when(intent.approval.approvedAt)}`}</dd>
  ${intent.signing === null ? "" : html`<dt>Safe tx hash</dt><dd class="mono">${intent.signing.safeTxHash}</dd><dt>Agent signs by</dt><dd>${when(intent.signing.signBy)}</dd>`}
  ${intent.broadcast === null ? "" : html`<dt>Broadcast</dt><dd>${intent.broadcast.ethTxHash === null ? "not sent yet" : txLink(intent.broadcast.ethTxHash)}${intent.broadcast.lastError === null ? "" : html` <span class="muted">(last error: ${intent.broadcast.lastError})</span>`}</dd>`}
  ${intent.execution === null ? "" : html`<dt>Executed</dt><dd>${txLink(intent.execution.transactionHash)} in block ${intent.execution.blockNumber}</dd>`}
</dl></div>
<h2>Evidence (audit log entries)</h2>
${auditTable(audit, true)}`,
  });
}

function auditTable(entries: readonly AuditEntry[], withBodies: boolean): Html {
  return html`<table><thead><tr><th>#</th><th>Kind</th><th>Intent</th><th>Time</th><th>Hash</th></tr></thead><tbody>
${entries.map(
  (e) => html`<tr>
  <td>${e.seq}</td><td>${e.kind}</td><td class="mono">${e.intentId ?? ""}</td><td>${when(e.createdMs)}</td>
  <td class="mono">${e.hash.slice(0, 16)}…<br /><span class="muted">prev ${e.prevHash.slice(0, 16)}…</span></td>
</tr>${withBodies ? html`<tr><td></td><td colspan="4"><pre>${JSON.stringify(JSON.parse(e.body), null, 2)}</pre></td></tr>` : ""}`,
)}</tbody></table>`;
}

export function auditPage(session: Session, verification: ChainVerification, entries: readonly AuditEntry[]): Html {
  return page({
    title: "Audit log",
    session,
    current: "audit",
    body: html`<h1>Audit log</h1>
${verification.ok
  ? html`<div class="flash">Chain verified: ${verification.entries} entries, every link and hash checked, ${verification.decisionsReplayed} decisions re-run with identical results. Head <span class="mono">${verification.head}</span></div>`
  : html`<div class="error">Chain broken at entry #${verification.seq}: ${verification.problem}</div>`}
<p class="muted">Append-only: the database refuses edits and deletes. Each entry's hash covers the previous entry's hash. Showing the latest ${entries.length}.</p>
${auditTable(entries, false)}`,
  });
}

interface AgentRow {
  readonly agent_id: string;
  readonly safe: string;
  readonly agent_address: string;
  readonly backup_address: string | null;
  readonly created_ms: string;
}

export function agentsPage(session: Session, agents: readonly AgentRow[], setups: readonly OnboardingRow[], explorer: string | null, flash: string | null): Html {
  const isAdmin = session.roles.includes("admin");
  const canCancel = isAdmin || session.roles.includes("approver");
  const open = setups.filter((s) => s.status === "awaiting_proofs" || s.status === "deploying");
  const ended = setups.filter((s) => s.status !== "awaiting_proofs" && s.status !== "deploying");
  const link = (kind: string, value: string) => (explorer === null ? html`<span class="mono">${value}</span>` : html`<a class="mono" href="${explorer}/${kind}/${value}" rel="noreferrer">${value}</a>`);

  const proof = (s: OnboardingRow, role: "agent" | "backup") => {
    const id = `${role}-${s.onboarding_id}`;
    const signer = role === "agent" ? s.agent_address : s.backup_address;
    if ((role === "agent" ? s.agent_signature : s.backup_signature) !== null) return html`<h3>${role} key ${badge("signed")}</h3><p class="mono">${signer}</p>`;
    return html`<h3>${role} key ${badge("pending")}</h3>
<p class="mono">${signer}</p>
<label for="message-${id}">Message to sign (EIP-712 typed data)</label><textarea id="message-${id}" readonly>${proofMessage(s, role)}</textarea>
${isAdmin
    ? html`<form method="post" action="/dashboard/agents/${s.onboarding_id}/proof">
  <input type="hidden" name="role" value="${role}" />
  <label for="signature-${id}">Signature</label><input type="text" id="signature-${id}" name="signature" placeholder="0x…" autocomplete="off" required />
  <div class="actions spaced"><button type="submit" class="primary">Submit ${role} signature</button>
  <button type="button" data-wallet-message="message-${id}" data-wallet-target="signature-${id}" data-wallet-signer="${signer}">Sign with browser wallet</button></div>
</form>`
    : ""}`;
  };
  const card = (s: OnboardingRow) => html`<div class="card">
  <h2>Setting up ${s.agent_id} ${badge(s.status)}</h2>
  <p>The Safe will be at <span class="mono">${s.safe}</span>. <strong>Don't send funds to it yet.</strong></p>
  ${s.status === "deploying"
    ? html`<p>Both keys signed. We are deploying the Safe.${s.deploy_tx_hash === null ? "" : html` Transaction ${link("tx", s.deploy_tx_hash)}.`}${s.last_error === null ? "" : html` <span class="muted">Last attempt failed (${s.last_error}); we'll try again at ${when(s.next_attempt_ms)}.</span>`}</p>`
    : html`<p class="muted">Setup <span class="mono">${s.onboarding_id}</span>. Both keys must sign by ${when(s.expires_ms)}. Signing moves no funds. The agent can also sign over the API: GET and POST /v1/onboardings/${s.onboarding_id}.</p>
  ${proof(s, "agent")}${proof(s, "backup")}`}
  ${canCancel ? html`<form class="inline" method="post" action="/dashboard/agents/${s.onboarding_id}/cancel" data-confirm="Cancel this agent's setup?"><div class="spaced"><button type="submit" class="danger">Cancel setup</button></div></form>` : ""}
</div>`;
  return page({
    title: "Agents",
    session,
    current: "agents",
    flash,
    body: html`<h1>Agents</h1>
${agents.length === 0
    ? html`<div class="card muted">No agents yet.</div>`
    : html`<table><thead><tr><th>Agent</th><th>Safe</th><th>Keys</th><th>Since</th></tr></thead><tbody>${agents.map(
        (a) => html`<tr><td>${a.agent_id}</td><td>${link("address", a.safe)}</td>
<td>agent <span class="mono">${a.agent_address}</span><br />backup <span class="mono">${a.backup_address ?? "—"}</span></td><td>${when(a.created_ms)}</td></tr>`,
      )}</tbody></table>`}
${open.map(card)}
${isAdmin
    ? html`<div class="card"><h2>Add an agent</h2>
<p class="hint">We deploy a new Safe owned by three keys: the agent's, ours, and your backup key. Any two can move its funds, so agent and backup together work without us. Keep the backup key offline and away from the agent. Ordinary wallets only.</p>
${stepUpForm(
  "/dashboard/agents/propose",
  "Propose with passkey",
  html`<label for="agent-id">Agent id</label><input type="text" id="agent-id" name="agentId" required />
<label for="agent-address">Agent key address</label><input type="text" id="agent-address" name="agentAddress" autocomplete="off" required />
<label for="backup-address">Backup key address</label><input type="text" id="backup-address" name="backupAddress" autocomplete="off" required /><br /><br />`,
)}</div>`
    : ""}
${ended.length === 0
    ? ""
    : html`<h2>Past setups</h2><table><thead><tr><th>Agent</th><th>Status</th><th>Safe</th><th>Ended</th></tr></thead><tbody>${ended.map(
        (s) => html`<tr><td>${s.agent_id}</td><td>${badge(s.status)}<br /><span class="muted">${s.last_error ?? ""}</span></td><td class="mono">${s.safe}</td><td>${when(s.resolved_ms)}</td></tr>`,
      )}</tbody></table>`}`,
  });
}

type Overview = Awaited<ReturnType<PolicyChanges["overview"]>>[number];

function fieldsTable(fields: Record<string, unknown>): Html {
  const list = (fields["whitelist"] as string[] | undefined) ?? [];
  return html`<dl>
  <dt>Per payment cap</dt><dd>${usdc(String(fields["perTxCap"]))}</dd>
  <dt>24h cap</dt><dd>${usdc(String(fields["rolling24hCap"]))}</dd>
  <dt>Human approval above</dt><dd>${usdc(String(fields["approvalThreshold"]))}</dd>
  <dt>Holds expire after</dt><dd>${Number(fields["holdTtlMs"]) / 3_600_000} hours</dd>
  <dt>Whitelist</dt><dd>${list.length === 0 ? html`<span class="muted">empty: every payment is refused</span>` : list.map((a) => html`<div class="mono">${a}</div>`)}</dd>
</dl>`;
}

const decimal = (base: unknown) => formatUnits(BigInt(String(base)), USDC_DECIMALS);

export function policiesPage(session: Session, agents: readonly Overview[], names: ReadonlyMap<string, string>, flash: string | null): Html {
  const isAdmin = session.roles.includes("admin");
  const canCancel = isAdmin || session.roles.includes("approver");
  const who = (id: string | null) => (id === null ? "—" : (names.get(id) ?? id));
  const pendingCard = (change: PolicyChangeRow) => html`<div class="card">
  <h2>Pending change ${badge("pending")}</h2>
  <p>Proposed by ${who(change.proposed_by)} at ${when(change.proposed_ms)}. Activates automatically at <strong>${when(change.activates_ms)}</strong> unless cancelled.</p>
  ${fieldsTable(JSON.parse(change.proposed) as Record<string, unknown>)}
  <div class="actions spaced">
    ${isAdmin && change.proposed_by !== session.memberId ? stepUpForm(`/dashboard/policy-changes/${change.change_id}/activate`, "Activate now (second admin)") : ""}
    ${canCancel ? html`<form class="inline" method="post" action="/dashboard/policy-changes/${change.change_id}/cancel"><button type="submit" class="danger">Cancel change</button></form>` : ""}
  </div>
</div>`;
  const proposeForm = (o: Overview) => {
    const f = o.active?.raw ?? { perTxCap: "0", rolling24hCap: "0", approvalThreshold: "0", holdTtlMs: 86_400_000, whitelist: [] };
    return html`<div class="card"><h2>Propose a change</h2>
<p class="hint">Lower limits and a smaller whitelist apply at once. Anything looser waits 24 hours, and everyone is told.</p>
${stepUpForm(
  `/dashboard/policies/${o.agent.agent_id}/propose`,
  "Review and confirm with passkey",
  html`<label for="perTxCap-${o.agent.agent_id}">Per payment cap (USDC)</label><input type="text" id="perTxCap-${o.agent.agent_id}" name="perTxCap" value="${decimal(f["perTxCap"])}" inputmode="decimal" required />
<label for="rolling-${o.agent.agent_id}">24h cap (USDC)</label><input type="text" id="rolling-${o.agent.agent_id}" name="rolling24hCap" value="${decimal(f["rolling24hCap"])}" inputmode="decimal" required />
<label for="threshold-${o.agent.agent_id}">Human approval above (USDC)</label><input type="text" id="threshold-${o.agent.agent_id}" name="approvalThreshold" value="${decimal(f["approvalThreshold"])}" inputmode="decimal" required />
<label for="ttl-${o.agent.agent_id}">Holds expire after (hours, 1–168)</label><input type="text" id="ttl-${o.agent.agent_id}" name="holdTtlHours" value="${Number(f["holdTtlMs"]) / 3_600_000}" inputmode="numeric" required />
<label for="whitelist-${o.agent.agent_id}">Whitelist (one address per line)</label><textarea id="whitelist-${o.agent.agent_id}" name="whitelist">${((f["whitelist"] as string[] | undefined) ?? []).join("\n")}</textarea><br /><br />`,
)}</div>`;
  };
  return page({
    title: "Policies",
    session,
    current: "policies",
    flash,
    body: html`<h1>Policies</h1>
${agents.length === 0 ? html`<div class="card muted">No agents registered yet. Add one under Agents.</div>` : ""}
${agents.map(
  (o) => html`<h2>${o.agent.agent_id}</h2>
<p class="muted">Safe <span class="mono">${o.agent.safe}</span> · agent key <span class="mono">${o.agent.agent_address}</span></p>
<div class="card">${o.active === null
    ? html`<p><strong>No policy yet.</strong> Every payment is refused until one is active.</p>`
    : html`<h2>Active: version ${o.active.version}</h2>${fieldsTable(o.active.raw)}`}</div>
${o.pending === null ? "" : pendingCard(o.pending)}
${isAdmin && o.pending === null ? proposeForm(o) : ""}
${o.history.length === 0
    ? ""
    : html`<table><thead><tr><th>Change</th><th>Status</th><th>Proposed</th><th>Resolved</th></tr></thead><tbody>${o.history.map(
        (c) => html`<tr><td>${c.direction}${c.applied_version === null ? "" : html` → v${c.applied_version}`}</td><td>${badge(c.status)}</td>
<td>${who(c.proposed_by)}<br /><span class="muted">${when(c.proposed_ms)}</span></td><td>${c.resolution ?? ""}<br /><span class="muted">${who(c.resolved_by)} · ${when(c.resolved_ms)}</span></td></tr>`,
      )}</tbody></table>`}`,
)}`,
  });
}

export function membersPage(session: Session, members: readonly MemberRow[], flash: string | null): Html {
  const isAdmin = session.roles.includes("admin");
  return page({
    title: "Members",
    session,
    current: "members",
    flash,
    body: html`<h1>Members</h1>
<table><thead><tr><th>Name</th><th>Email</th><th>Roles</th><th>Status</th><th>Joined</th><th></th></tr></thead><tbody>
${members.map(
  (m) => html`<tr><td>${m.name}</td><td class="mono">${m.email}</td><td>${m.roles.join(", ")}</td><td>${badge(m.status)}</td><td>${when(m.activated_ms)}</td>
<td>${isAdmin && m.member_id !== session.memberId
    ? stepUpForm(`/dashboard/members/${m.member_id}/remove`, "Remove", html``, "danger")
    : ""}</td></tr>`,
)}</tbody></table>
${isAdmin
  ? html`<div class="card"><h2>Invite someone</h2>
<p class="hint">They get a single-use link by email, valid for 72 hours. Everyone in the tenant is told.</p>
${stepUpForm(
  "/dashboard/members/invite",
  "Invite with passkey",
  html`<label for="invite-name">Name</label><input type="text" id="invite-name" name="name" required />
<label for="invite-email">Email</label><input type="email" id="invite-email" name="email" required />
<label>Roles</label><div class="checks">
<label><input type="checkbox" name="roles" value="admin" /> Admin</label>
<label><input type="checkbox" name="roles" value="approver" /> Approver</label>
<label><input type="checkbox" name="roles" value="viewer" checked /> Viewer</label></div><br />`,
)}</div>`
  : ""}`,
  });
}

export function notificationsPage(
  session: Session,
  rows: readonly { id: string; created_ms: string; recipient: string; subject: string; summary: string; status: string; attempts: number }[],
): Html {
  return page({
    title: "Notifications",
    session,
    current: "notifications",
    body: html`<h1>Notifications</h1>
<p class="muted">Everything we email also appears here.</p>
${rows.length === 0
  ? html`<div class="card muted">No notifications yet.</div>`
  : html`<table><thead><tr><th>Time</th><th>To</th><th>Subject</th><th>Delivery</th></tr></thead><tbody>${rows.map(
      (n) => html`<tr><td>${when(n.created_ms)}</td><td class="mono">${n.recipient}</td><td><strong>${n.subject}</strong><br /><span class="muted">${n.summary}</span></td>
<td>${badge(n.status)}${n.attempts > 1 ? html`<br /><span class="muted">${n.attempts} attempts</span>` : ""}</td></tr>`,
    )}</tbody></table>`}`,
  });
}
