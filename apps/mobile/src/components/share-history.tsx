import { useEffect, useState } from "react";
import { Alert, View } from "react-native";
import { shareStatus, t, tn, type Item, type ShareState, type ShareStatus } from "@openpassword/core";
import { copyText } from "@/lib/clipboard";
import { dateLocale } from "@/lib/i18n";
import { canEdit, revokeShareLink, shareStates, shareUrl, UserError, useVault } from "@/lib/vault";
import { I, IconButton, Row, Section, useToast } from "@/ui/kit";
import { useColors } from "@/ui/theme";

/** The links an item has had, also expired and deleted ones, with what the server knows of them (views). */
export function ShareHistory({ item, onlyActive }: { item: Item; onlyActive?: boolean }) {
  const c = useColors();
  const toast = useToast();
  const offline = useVault((s) => s.offline);
  const [states, setStates] = useState<Map<string, ShareState> | null>(null);
  const [now] = useState(() => Date.now());
  const count = item.shares?.length ?? 0;
  useEffect(() => {
    if (!count || offline) return;
    let live = true;
    void shareStates().then((s) => live && setStates(s));
    return () => {
      live = false;
    };
  }, [count, offline, item.version]);

  const rows = (item.shares ?? []).map((s) => ({ s, state: states?.get(s.id), status: shareStatus(s, states?.get(s.id), now) })).filter((r) => !onlyActive || r.status === "active");
  if (!rows.length) return null;
  const day = (ms: number) => new Date(ms).toLocaleDateString(dateLocale());
  const label = (status: ShareStatus, expiresAt: number) =>
    status === "active" ? t("Expires {date}", { date: day(expiresAt) }) : status === "used" ? t("Used") : status === "expired" ? t("Expired {date}", { date: day(expiresAt) }) : t("Deleted link");

  const revoke = (id: string) =>
    Alert.alert(t("Revoke link?"), t("Nobody can open it any more. People who already did may have saved what they saw."), [
      { text: t("Cancel"), style: "cancel" },
      { text: t("Revoke"), style: "destructive", onPress: () => void revokeShareLink(item, id).then(() => toast(t("Link revoked")), (e) => Alert.alert(t("Couldn't revoke the link"), e instanceof UserError ? e.message : String(e))) },
    ]);

  return (
    <Section title={onlyActive ? t("Active Links") : t("Sharing History")}>
      {rows.map(({ s, state, status }) => (
        <Row
          key={s.id}
          testID={`share-${status}`}
          icon={I.link}
          iconColor={status === "active" ? undefined : c.tertiary}
          title={label(status, s.expiresAt)}
          subtitle={[
            t("Created {date}", { date: day(s.createdAt) }),
            s.emails.length ? s.emails.join(", ") : t("Anyone with the link"),
            s.oneTime ? t("One view") : null,
            state ? tn("1 view", "{count} views", state.views) : null,
          ]
            .filter(Boolean)
            .join(" · ")}
          chevron={false}
          onPress={
            status === "active"
              ? async () => {
                  await copyText(shareUrl(s), false);
                  toast(t("Copied link"));
                }
              : undefined
          }
          right={status === "active" && !offline && canEdit(item.vaultId) ? <View style={{ marginLeft: 8 }}><IconButton icon={I.trash} label={t("Revoke link")} color={c.danger} size={18} onPress={() => revoke(s.id)} /></View> : null}
        />
      ))}
    </Section>
  );
}
