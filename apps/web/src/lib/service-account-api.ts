"use client";
import { ApiError, t } from "@openpassword/core";
import { api } from "@/lib/client";
import type { ServiceAccount, ServiceAccountDetail, ServiceAccountRotation } from "./service-account-types";

/** The admin console's service account calls that only the web app makes (server/service-accounts.ts). */
async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { "x-opw-client": "1" };
  if (api.token) headers.authorization = `Bearer ${api.token}`;
  if (body !== undefined) headers["content-type"] = "application/json";
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(20_000) });
  if (!res.ok) {
    const data = (await res.json().catch(() => ({}))) as { error?: string; code?: string } & Record<string, unknown>;
    throw new ApiError(res.status, data.code ?? "error", data.error ? t(data.error) : res.statusText, data);
  }
  return (await res.json()) as T;
}

const base = (id: string) => `/api/admin/service-accounts/${encodeURIComponent(id)}`;

export const serviceAccounts = () => api.serviceAccounts() as Promise<ServiceAccount[]>;
export const createServiceAccount = (body: Parameters<typeof api.createServiceAccount>[0] & { expiresAt: number | null }) => api.createServiceAccount(body) as Promise<ServiceAccount>;
export const serviceAccountDetail = (id: string) => request<ServiceAccountDetail>("GET", base(id));
export const setServiceAccountExpiry = (id: string, expiresAt: number | null) => request<ServiceAccount>("PATCH", base(id), { expiresAt });
export const rotateServiceAccount = (id: string, body: ServiceAccountRotation) => request<ServiceAccount>("POST", `${base(id)}/rotate`, body);
