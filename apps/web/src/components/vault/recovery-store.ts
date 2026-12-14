"use client";
import { create } from "zustand";
import { recoveryOverview } from "@/lib/recovery-api";
import type { RecoveryOverview } from "@/lib/recovery-types";

/** The "ways back in" overview, shared by the reminder banner and Settings → Recovery. */
export const useRecovery = create<{ overview: RecoveryOverview | null }>(() => ({ overview: null }));

export const refreshRecovery = () =>
  recoveryOverview()
    .then((overview) => useRecovery.setState({ overview }))
    .catch(() => {});
