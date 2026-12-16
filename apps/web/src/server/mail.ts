import "server-only";
import fs from "node:fs";
import path from "node:path";
import nodemailer, { type Transporter } from "nodemailer";
import { DATA_DIR } from "./db";
import { logger } from "./log";

/**
 * Outgoing email. Configure SMTP with SMTP_URL (e.g. smtps://user:pass@smtp.example.com:465) and
 * MAIL_FROM. Without SMTP_URL, messages are written to .data/outbox/ and logged, so development and
 * self-hosting without email still work (admins also see invitation/recovery links in the UI).
 */
let transport: Transporter | null | undefined;

function transporter(): Transporter | null {
  if (transport !== undefined) return transport;
  transport = process.env.SMTP_URL ? nodemailer.createTransport(process.env.SMTP_URL) : null;
  return transport;
}

export const emailConfigured = () => !!process.env.SMTP_URL;

const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);

function layout(title: string, body: string, action?: { label: string; url: string }) {
  return `<!doctype html><html><body style="margin:0;background:#f3f3f5;font:15px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#1b1b1d">
<div style="max-width:520px;margin:32px auto;background:#fff;border-radius:14px;padding:32px;border:1px solid #e1e1e5">
<div style="font-weight:700;font-size:17px;margin-bottom:20px"><span style="display:inline-block;width:26px;height:26px;border-radius:7px;background-color:#3a52e3;background-image:linear-gradient(180deg,#4063f0,#353fd6);font-size:0;line-height:0;margin-right:9px;vertical-align:middle"><span style="display:block;width:8px;height:8px;margin:5px auto 0;border:4px solid #f8fafe;border-top-color:#b0cbff;border-radius:50%;transform:rotate(45deg)"></span></span><span style="vertical-align:middle;letter-spacing:-0.01em">OpenPassword</span></div>
<h1 style="font-size:20px;margin:0 0 12px">${esc(title)}</h1>${body}
${action ? `<p style="margin:24px 0"><a href="${esc(action.url)}" style="background:#0d5be9;color:#fff;text-decoration:none;padding:11px 18px;border-radius:8px;font-weight:600;display:inline-block">${esc(action.label)}</a></p><p style="font-size:12px;color:#8e8e96;word-break:break-all">${esc(action.url)}</p>` : ""}
</div></body></html>`;
}

export interface Mail {
  to: string;
  subject: string;
  title: string;
  paragraphs: string[];
  action?: { label: string; url: string };
}

let outboxSeq = 0;

/**
 * Recipient for log lines: the address in development, only its domain's shape in production (logs often end up in
 * places with weaker access control than the database).
 */
function logRecipient(to: string): string {
  if (process.env.NODE_ENV !== "production") return to;
  const domain = to.split("@")[1] ?? "";
  return `…@${domain.replace(/^[^.]+/, (s) => (s.length > 2 ? `${s[0]}…` : s))}`;
}

/** Sends (or, without SMTP, stores) an email. Never throws: email problems must not break the request. */
export async function sendMail(m: Mail): Promise<boolean> {
  const html = layout(m.title, m.paragraphs.map((p) => `<p style="margin:0 0 12px">${esc(p)}</p>`).join(""), m.action);
  const text = [m.title, "", ...m.paragraphs, ...(m.action ? ["", `${m.action.label}: ${m.action.url}`] : [])].join("\n");
  const from = process.env.MAIL_FROM ?? "OpenPassword <no-reply@openpassword.local>";
  const t = transporter();
  if (t) {
    try {
      await t.sendMail({ from, to: m.to, subject: m.subject, text, html });
      return true;
    } catch (e) {
      logger.error("mail: failed to send", { subject: m.subject, recipient: logRecipient(m.to), err: e });
      return false;
    }
  }
  try {
    const dir = path.join(DATA_DIR, "outbox");
    fs.mkdirSync(dir, { recursive: true });
    // The sequence number keeps two messages to the same address in the same millisecond apart — also when several
    // server processes share the data directory (exclusive create, next number if taken).
    const content = `From: ${from}\nTo: ${m.to}\nSubject: ${m.subject}\nContent-Type: text/plain; charset=utf-8\n\n${text}\n`;
    let file = "";
    for (let tries = 0; ; tries++) {
      file = path.join(dir, `${Date.now()}-${String(outboxSeq++ % 1000).padStart(3, "0")}-${m.to.replace(/[^a-z0-9@.]/gi, "_")}.eml`);
      try {
        fs.writeFileSync(file, content, { flag: "wx" });
        break;
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST" || tries >= 1000) throw e;
      }
    }
    // The file name contains the address: log it only outside production.
    logger.info("mail: SMTP_URL not set, saved to the outbox", {
      subject: m.subject,
      recipient: logRecipient(m.to),
      file: process.env.NODE_ENV === "production" ? path.basename(dir) : file,
    });
    // Local development: show the message too, so sign-up codes and invitation links are easy to find.
    if (process.env.NODE_ENV === "development") logger.info("mail: message (development only)", { message: "\n" + text });
  } catch (e) {
    logger.warn("mail: couldn't write to the outbox", { subject: m.subject, err: e });
  }
  return false;
}
