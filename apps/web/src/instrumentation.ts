/**
 * Runs once when the server starts, before it handles requests (Node.js runtime only): see server/startup.ts.
 */
export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { startup } = await import("./server/startup");
    await startup();
  }
}
