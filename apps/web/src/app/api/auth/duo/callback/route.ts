import { throttle } from "@/server/auth";
import { finishDuoPrompt } from "@/server/duo";
import { appUrl, clientIp, route } from "@/server/http";

/** Duo sends the browser here with a code after the prompt. The result is collected by the app that started it. */
export const GET = route(async (req) => {
  throttle(`duo-callback:${clientIp(req)}`, 60);
  const q = new URL(req.url).searchParams;
  const result = await finishDuoPrompt(req, q.get("state") ?? "", q.get("duo_code") ?? q.get("code") ?? "");
  return new Response(null, { status: 303, headers: { location: `${appUrl(req)}/duo?result=${result}`, "referrer-policy": "no-referrer", "cache-control": "no-store" } });
});
