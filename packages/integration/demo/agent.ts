/** `pnpm agent <command>`: tells the agent inside a running `pnpm live` what to do. */
const reply = await fetch("http://127.0.0.1:8790", {
  method: "POST",
  headers: { "x-live-control": "1" },
  body: JSON.stringify(process.argv.slice(2)),
}).catch(() => null);
if (reply === null) {
  console.error("Nothing is running. Start `pnpm live` in another terminal and wait for \"Ready\".");
  process.exitCode = 1;
} else {
  process.stdout.write(await reply.text());
  if (!reply.ok) process.exitCode = 1;
}
