import { router } from "expo-router";
import { useEffect, useMemo, useState } from "react";
import { Alert, Text, View } from "react-native";
import { getPassword, getUsername, hostname, itemState, newItem, newWebsite, type Item, t } from "@openpassword/core";
import { finishSaveRequest, lastInbound, nextSaveRequest, pendingInbound, setSaveScreenOpen, useSaveRequest, type SaveRequest } from "@/lib/autofill";
import { openEditorWithDraft } from "@/lib/editor-bridge";
import { canEdit, createItem, personalVault, updateItem, UserError, useVault } from "@/lib/vault";
import { ItemRow } from "@/components/item-row";
import { Button, Empty, I, Row, Screen, Section } from "@/ui/kit";
import { useColors } from "@/ui/theme";

const urlFor = (r: SaveRequest) =>
  r.webDomain ? `${r.webScheme === "http" ? "http" : "https"}://${r.webDomain}` : r.packageName ? `androidapp://${r.packageName}${r.packageCert ? `#sha256=${r.packageCert}` : ""}` : "";

function draftFor(r: SaveRequest, vaultId: string, userId?: string): Item {
  if (r.kind === "card") {
    const it = newItem("CREDIT_CARD", vaultId, userId);
    const set = (label: string, v?: string) => {
      const f = it.sections.flatMap((s) => s.fields).find((x) => x.label === label);
      if (f && v) f.value = v;
    };
    set("cardholder name", r.card?.holder);
    set("number", r.card?.number?.replace(/\s/g, ""));
    set("verification number", r.card?.cvv);
    if (r.card?.expYear && r.card.expMonth) set("expiry date", `${r.card.expYear.length === 2 ? "20" + r.card.expYear : r.card.expYear}-${r.card.expMonth.padStart(2, "0")}`);
    it.title = r.title || t("Credit Card");
    return it;
  }
  if (r.kind === "identity") {
    const it = newItem("IDENTITY", vaultId, userId);
    const fields = it.sections.flatMap((s) => s.fields);
    const set = (label: string, v?: string) => {
      const f = fields.find((x) => x.label === label);
      if (f && v) f.value = v;
    };
    const id = r.identity ?? {};
    set("first name", id.firstName);
    set("last name", id.lastName);
    set("email", id.email);
    set("cell", id.phone);
    set("company", id.company);
    const addr = fields.find((f) => f.type === "address");
    if (addr) addr.address = { street: id.street ?? "", city: id.city ?? "", state: id.state ?? "", zip: id.zip ?? "", country: id.country ?? "" };
    it.title = r.title || [id.firstName, id.lastName].filter(Boolean).join(" ") || t("Identity");
    return it;
  }
  const it = newItem("LOGIN", vaultId, userId);
  const u = it.sections[0].fields.find((f) => f.purpose === "USERNAME");
  const p = it.sections[0].fields.find((f) => f.purpose === "PASSWORD");
  if (u) u.value = r.username ?? "";
  if (p) p.value = r.password ?? "";
  const url = urlFor(r);
  it.websites = url ? [{ ...newWebsite(url) }] : [];
  it.title = r.title || (r.webDomain ? hostname(r.webDomain) : r.packageName?.split(".").slice(-2).join(".") ?? t("Login"));
  return it;
}

/** "Save to OpenPassword": a login, card or address captured by the Android autofill service (or iOS extension). */
export default function Save() {
  const c = useColors();
  const items = useVault((s) => s.items);
  const user = useVault((s) => s.user);
  const req = useSaveRequest();
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setSaveScreenOpen(true);
    // opened from the "Save to OpenPassword" deep link: fetch what the autofill service queued
    void pendingInbound();
    return () => setSaveScreenOpen(false);
  }, []);

  const matches = useMemo(() => {
    if (!req || req.kind !== "login") return [];
    const host = req.webDomain?.toLowerCase().replace(/^www\./, "");
    const pkgUrl = req.packageName ? `androidapp://${req.packageName}` : null;
    return Object.values(items).filter(
      (i) =>
        itemState(i) === "active" &&
        i.category === "LOGIN" &&
        canEdit(i.vaultId) && // updating needs "Edit items" in its vault
        i.websites.some((w) => (host && hostname(w.url).toLowerCase() === host) || (pkgUrl && w.url.trim().split("#")[0] === pkgUrl)),
    );
  }, [items, req]);

  function next() {
    finishSaveRequest();
    if (!nextSaveRequest()) router.back();
  }

  async function saveNew(edit: boolean) {
    if (!req) return;
    const vault = personalVault();
    if (!vault) return Alert.alert(t("There's no vault you can save to."));
    const draft = draftFor(req, vault.id, user?.id);
    if (edit) {
      setSaveScreenOpen(false);
      finishSaveRequest();
      router.back();
      setTimeout(() => openEditorWithDraft(draft), 350);
      return;
    }
    setBusy(true);
    try {
      await createItem(draft);
      next();
    } catch (e) {
      Alert.alert(t("Couldn't save"), e instanceof UserError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function update(target: Item) {
    if (!req) return;
    setBusy(true);
    try {
      await updateItem(target.id, (cur) => {
        const u = cur.sections[0].fields.find((f) => f.purpose === "USERNAME");
        const p = cur.sections[0].fields.find((f) => f.purpose === "PASSWORD");
        if (u && req.username) u.value = req.username;
        if (p && req.password) p.value = req.password;
        return cur;
      });
      next();
    } catch (e) {
      Alert.alert(t("Couldn't save"), e instanceof UserError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  if (!req) return <Empty icon={I.check} title={t("Nothing to save")} subtitle={lastInbound ? t("Last check {when}", { when: lastInbound }) : undefined} />;
  const site = req.webDomain ?? req.packageName ?? "";
  // whole sentences per kind, so that translations can decline them
  const question =
    req.kind === "card"
      ? site ? t("Save this credit card for {site} in OpenPassword?", { site }) : t("Save this credit card in OpenPassword?")
      : req.kind === "identity"
        ? site ? t("Save this address for {site} in OpenPassword?", { site }) : t("Save this address in OpenPassword?")
        : site ? t("Save this login for {site} in OpenPassword?", { site }) : t("Save this login in OpenPassword?");
  return (
    <Screen testID="save-screen">
      <Text style={{ color: c.text, fontSize: 17, marginHorizontal: 20, marginTop: 16, lineHeight: 24 }}>
        {question}
      </Text>
      <Section title={t("What was entered")}>
        {req.kind === "login" ? <Row title={req.username || t("(no username)")} subtitle={t("username")} chevron={false} /> : null}
        {req.kind === "login" ? <Row title={"•".repeat(Math.min(12, req.password?.length ?? 0)) || t("(no password)")} subtitle={t("password")} chevron={false} /> : null}
        {req.kind === "card" ? <Row title={`•••• ${req.card?.number?.slice(-4) ?? ""}`} subtitle={[req.card?.holder, req.card?.expMonth && `${req.card.expMonth}/${req.card.expYear}`].filter(Boolean).join(" · ")} chevron={false} /> : null}
        {req.kind === "identity" ? <Row title={[req.identity?.firstName, req.identity?.lastName].filter(Boolean).join(" ") || req.identity?.email || t("Address")} subtitle={[req.identity?.street, req.identity?.city].filter(Boolean).join(", ")} chevron={false} /> : null}
      </Section>
      <View style={{ marginHorizontal: 16, marginTop: 20 }}>
        <Button title={req.kind === "card" ? t("Save as New Card") : req.kind === "identity" ? t("Save as New Identity") : t("Save as New Login")} onPress={() => saveNew(false)} busy={busy} testID="save-new" />
        <Button title={t("Edit Before Saving")} kind="secondary" onPress={() => saveNew(true)} style={{ marginTop: 10 }} />
      </View>
      {matches.length ? (
        <Section title={t("Or update an existing login")} footer={t("The username and password replace the ones in the item; the old password stays in its history.")}>
          {matches.map((i) => (
            <View key={i.id}>
              <ItemRow item={i} onPress={() => update(i)} />
              {getUsername(i) === req.username && getPassword(i) === req.password ? <Text style={{ color: c.secondary, fontSize: 12, marginLeft: 64, marginBottom: 6 }}>{t("Already up to date")}</Text> : null}
            </View>
          ))}
        </Section>
      ) : null}
      <Button title={t("Not Now")} kind="plain" onPress={next} style={{ marginTop: 16 }} />
    </Screen>
  );
}
