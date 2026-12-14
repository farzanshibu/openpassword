import { requireUser, throttle } from "@/server/auth";
import { duoStatus, startDuo } from "@/server/duo";
import { body, json, route } from "@/server/http";

/**
 * A Duo prompt to confirm a sensitive change while signed in (turning Travel Mode off). Without `duoTx`: starts one.
 * With it: says whether it's finished; the change itself then redeems it.
 */
export const POST = route(async (req) => {
  const { user } = requireUser(req, { mfaExempt: true });
  const b = await body<{ duoTx?: string }>(req).catch(() => ({ duoTx: undefined }));
  if (b.duoTx) {
    throttle(`duo-poll:${user.id}`, 150);
    return json({ status: duoStatus(b.duoTx, user.id) });
  }
  throttle(`duo-start:${user.id}`, 10);
  return json(await startDuo(req, user));
});
