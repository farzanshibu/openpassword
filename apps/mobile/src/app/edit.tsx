import * as DocumentPicker from "expo-document-picker";
import * as ImagePicker from "expo-image-picker";
import { Stack, router, useLocalSearchParams } from "expo-router";
import { useEffect, useRef, useState } from "react";
import { Alert, KeyboardAvoidingView, Pressable, Text, TextInput, View } from "react-native";
import {
  CATEGORY_MAP,
  DEFAULT_GENERATOR,
  SOCIAL_PROVIDERS,
  addSignInMethod,
  findProviderAccountItem,
  getUsername,
  itemFileIds,
  socialProvider,
  vaultCan,
  generatePassword,
  itemFromTemplate,
  makeTemplate,
  newId,
  newItem,
  newLocation,
  newWebsite,
  parseCoordinates,
  parseOtp,
  type AutofillBehavior,
  type CategoryId,
  type Field,
  type FieldType,
  type Item,
  type ItemLocation,
  type Section as ItemSection,
  getLocale,
  msg,
  t,
} from "@openpassword/core";
import { openGenerator, scanCode, takeDraft } from "@/lib/editor-bridge";
import { ALERT_CHOICES, alertDaysOf, alertLabel } from "@/lib/expiry";
import { canLocate, currentPosition } from "@/lib/nearby";
import { attachmentStorage, createItem, discardAttachment, formatBytes, onStorageChange, defaultVault, updateItem, uploadAttachment, UserError, useVault } from "@/lib/vault";
import { formatSize } from "@/components/fields";
import { Button, Icon, I, IconButton, mono, ProviderBadge, Screen, Section } from "@/ui/kit";
import { useColors } from "@/ui/theme";
import { builtIn } from "@/lib/i18n";

const ADDABLE: { type: FieldType; label: string }[] = [
  { type: "text", label: msg("Text") },
  { type: "concealed", label: msg("Password") },
  { type: "email", label: msg("Email") },
  { type: "url", label: msg("URL") },
  { type: "phone", label: msg("Phone") },
  { type: "date", label: msg("Date") },
  { type: "monthYear", label: msg("Month/Year") },
  { type: "otp", label: msg("One-Time Password") },
  { type: "multiline", label: msg("Multi-line Text") },
];

const AUTOFILL_NEXT: Record<AutofillBehavior, AutofillBehavior> = { default: "exact", exact: "never", never: "default" };
const AUTOFILL_LABEL: Record<AutofillBehavior, string> = { default: msg("Fill on this site and subdomains"), exact: msg("Fill on this exact host only"), never: msg("Never fill") };

/** New logins start with a generated password. */
function withPassword(item: Item): Item {
  const pw = item.sections.flatMap((s) => s.fields).find((f) => f.purpose === "PASSWORD");
  if (pw && !pw.value) {
    pw.recipe ??= DEFAULT_GENERATOR;
    pw.value = generatePassword(pw.recipe);
  }
  return item;
}

export default function Edit() {
  const c = useColors();
  const params = useLocalSearchParams<{ id?: string; category?: string; draft?: string; template?: string; layoutOf?: string }>();
  const existing = useVault((s) => (params.id ? s.items[params.id] : undefined));
  const vaults = useVault((s) => s.vaults);
  const itemsMap = useVault((s) => s.items);
  const [pickingProvider, setPickingProvider] = useState(false);
  // new items only go to vaults that grant "Create items" (docs/vault-permissions.md, rule 7)
  const writable = vaults.filter((v) => vaultCan(v, "create_items"));
  const [draft, setDraft] = useState<Item>(() => {
    if (existing) return structuredClone(existing);
    const fromSave = params.draft ? takeDraft() : null;
    if (fromSave) return fromSave;
    const from = params.template ? itemsMap[params.template] : undefined;
    // "Save as Template": the layout of an item, to name and adjust before it's saved
    if (params.layoutOf && itemsMap[params.layoutOf]) return makeTemplate(itemsMap[params.layoutOf]);
    if (from) {
      const home = writable.find((v) => v.id === from.vaultId) ?? defaultVault() ?? writable[0];
      return withPassword(itemFromTemplate(from, home?.id ?? ""));
    }
    const cat = (params.category && params.category in CATEGORY_MAP ? params.category : "LOGIN") as CategoryId;
    const it = newItem(cat, defaultVault()?.id ?? writable[0]?.id ?? "");
    return params.template === "new" ? { ...it, template: true } : withPassword(it);
  });
  const [tags, setTags] = useState(draft.tags.join(", "));
  const [busy, setBusy] = useState(false);
  const [adding, setAdding] = useState<string | null>(null);
  const [storage, setStorage] = useState<{ used: number; limit: number | null } | null>(null);
  // files uploaded in this editor: deleted again if the item isn't saved with them
  const uploaded = useRef<string[]>([]);
  const savedFiles = useRef<Set<string> | null>(null);
  useEffect(
    () => () => {
      for (const id of uploaded.current) if (!savedFiles.current?.has(id)) void discardAttachment(id);
    },
    [],
  );
  useEffect(() => {
    let live = true;
    void attachmentStorage().then((s) => live && s && setStorage(s));
    const off = onStorageChange((s) => setStorage(s));
    return () => {
      live = false;
      off();
    };
  }, []);
  const isNew = !existing;
  const def = CATEGORY_MAP[draft.category];

  const patchField = (sid: string, fid: string, patch: Partial<Field>) =>
    setDraft((d) => ({ ...d, sections: d.sections.map((s) => (s.id !== sid ? s : { ...s, fields: s.fields.map((f) => (f.id === fid ? { ...f, ...patch } : f)) })) }));
  const removeField = (sid: string, fid: string) =>
    setDraft((d) => ({ ...d, sections: d.sections.map((s) => (s.id !== sid ? s : { ...s, fields: s.fields.filter((f) => f.id !== fid) })) }));
  const addField = (sid: string, type: FieldType, label: string) => {
    const f: Field = { id: newId(), type, label: label === "password" || getLocale() === "en" ? label.toLowerCase() : t(label), value: "" };
    setDraft((d) => ({ ...d, sections: d.sections.map((s) => (s.id === sid ? { ...s, fields: [...s.fields, f] } : s)) }));
    setAdding(null);
  };
  /** "Sign in with …": links your item for that provider account when there's exactly one (or one for the account) */
  const addMethod = (providerId: string) => {
    const linked = findProviderAccountItem(Object.values(itemsMap), providerId);
    setDraft((d) => addSignInMethod(d, providerId, linked ? getUsername(linked) || undefined : undefined, linked?.id));
    setPickingProvider(false);
  };
  const addSection = () => setDraft((d) => ({ ...d, sections: [...d.sections, { id: newId(), title: t("New Section"), fields: [] }] }));

  async function attach(source: "files" | "photos") {
    let a: { uri: string; name: string; mimeType?: string | null } | null = null;
    if (source === "photos") {
      const r = await ImagePicker.launchImageLibraryAsync({ mediaTypes: ["images"], quality: 1 });
      const p = r.canceled ? null : r.assets[0];
      if (p) a = { uri: p.uri, name: p.fileName ?? `photo-${Date.now()}.jpg`, mimeType: p.mimeType ?? "image/jpeg" };
    } else {
      const r = await DocumentPicker.getDocumentAsync({ copyToCacheDirectory: true, multiple: false });
      if (!r.canceled && r.assets?.[0]) a = r.assets[0];
    }
    if (!a) return;
    setBusy(true);
    try {
      const ref = await uploadAttachment(draft.vaultId, a.uri, a.name, a.mimeType ?? "application/octet-stream", draft.id);
      uploaded.current.push(ref.fileId);
      const f: Field = { id: newId(), type: "file", label: "file", value: a.name, file: ref };
      setDraft((d) => ({ ...d, sections: d.sections.map((s, i) => (i === 0 ? { ...s, fields: [...s.fields, f] } : s)) }));
    } catch (e) {
      Alert.alert(t("Couldn't attach the file"), e instanceof UserError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function save() {
    const otp = draft.sections.flatMap((s) => s.fields).find((f) => f.type === "otp" && f.value && !parseOtp(f.value));
    if (otp) {
      Alert.alert(t("Check the one-time password"), t("Enter an otpauth:// link or the base32 secret from the site's setup page."));
      return;
    }
    const final: Item = {
      ...draft,
      title: draft.title.trim() || t(def.name),
      tags: [...new Set(tags.split(",").map((tag) => tag.trim()).filter(Boolean))],
      websites: draft.websites.filter((w) => w.url.trim()).map((w) => ({ ...w, url: w.url.trim() })),
    };
    setBusy(true);
    try {
      if (isNew) {
        const saved = await createItem(final);
        savedFiles.current = new Set(itemFileIds(saved));
        router.dismiss();
        router.push({ pathname: "/item/[id]", params: { id: saved.id } });
      } else {
        const saved = await updateItem(final.id, () => final);
        savedFiles.current = new Set(itemFileIds(saved));
        router.back();
      }
    } catch (e) {
      Alert.alert(t("Couldn't save"), e instanceof UserError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <KeyboardAvoidingView style={{ flex: 1 }} enabled={false /* Screen adjusts its insets for the keyboard */}>
      <Stack.Screen
        options={{
          title: isNew && draft.template ? t("New Template") : isNew ? t("New {category}", { category: t(def.name) }) : t("Edit"),
          headerLeft: () => <Button title={t("Cancel")} kind="plain" onPress={() => router.back()} style={{ paddingVertical: 4, paddingHorizontal: 4, marginRight: 8 }} />,
          headerRight: () => <Button title={t("Save")} kind="plain" busy={busy} onPress={save} testID="edit-save" style={{ paddingVertical: 4, paddingHorizontal: 4 }} />,
        }}
      />
      <Screen testID="editor">
        <View style={{ marginHorizontal: 16, marginTop: 12, backgroundColor: c.card, borderRadius: 12, padding: 14 }}>
          <TextInput
            testID="edit-title"
            value={draft.title}
            onChangeText={(title) => setDraft((d) => ({ ...d, title }))}
            placeholder={t(def.name)}
            placeholderTextColor={c.tertiary}
            style={{ color: c.text, fontSize: 22, fontWeight: "700" }}
          />
        </View>

        {isNew && writable.length > 1 ? (
          <Section title={t("Vault")}>
            <View style={{ flexDirection: "row", flexWrap: "wrap", padding: 10, gap: 8 }}>
              {writable.map((v) => (
                <Chip key={v.id} label={v.name} on={draft.vaultId === v.id} onPress={() => setDraft((d) => ({ ...d, vaultId: v.id }))} />
              ))}
            </View>
          </Section>
        ) : null}

        {draft.sections.map((s, si) => (
          <Section key={s.id}>
            {si > 0 ? (
              <View style={{ flexDirection: "row", alignItems: "center", paddingHorizontal: 16, paddingVertical: 8 }}>
                <TextInput value={builtIn(s.title)} onChangeText={(title) => setDraft((d) => ({ ...d, sections: d.sections.map((x) => (x.id === s.id ? { ...x, title } : x)) }))} placeholder={t("Section title")} placeholderTextColor={c.tertiary} style={{ flex: 1, color: c.secondary, fontWeight: "600", fontSize: 14 }} />
                <IconButton icon={I.trash} label={t("Delete section")} color={c.danger} size={18} onPress={() => setDraft((d) => ({ ...d, sections: d.sections.filter((x) => x.id !== s.id) }))} />
              </View>
            ) : null}
            {s.fields.map((f) => (
              <FieldEditor key={f.id} section={s} field={f} onChange={(p) => patchField(s.id, f.id, p)} onRemove={() => removeField(s.id, f.id)} />
            ))}
            {adding === s.id ? (
              <View style={{ flexDirection: "row", flexWrap: "wrap", padding: 10, gap: 8 }}>
                {ADDABLE.map((a) => (
                  <Chip key={a.type} label={t(a.label)} onPress={() => addField(s.id, a.type, a.type === "concealed" ? "password" : a.label)} />
                ))}
              </View>
            ) : (
              <Pressable onPress={() => setAdding(s.id)} style={{ flexDirection: "row", alignItems: "center", padding: 14 }} accessibilityRole="button" accessibilityLabel={t("Add field")}>
                <Icon name={I.add} color={c.accent} size={18} />
                <Text style={{ color: c.accent, marginLeft: 8, fontSize: 16 }}>{t("Add Field")}</Text>
              </Pressable>
            )}
          </Section>
        ))}

        {draft.category === "LOGIN" || draft.category === "PASSWORD" ? (
          <Section title={isNew ? t("I Sign In With") : t("Sign-In Methods")} footer={isNew ? t("For sites where you use another account instead of a password. OpenPassword reminds you which one when you're back on the site.") : undefined}>
            {pickingProvider || (isNew && !draft.sections.some((s) => s.fields.some((f) => f.signIn))) ? (
              <View style={{ flexDirection: "row", flexWrap: "wrap", padding: 10, gap: 8 }}>
                {SOCIAL_PROVIDERS.slice(0, pickingProvider ? undefined : 6).map((p) => (
                  <Pressable key={p.id} testID={`provider-${p.id}`} accessibilityRole="button" accessibilityLabel={t("Sign in with {provider}", { provider: p.name })} onPress={() => addMethod(p.id)} style={{ flexDirection: "row", alignItems: "center", gap: 6, paddingHorizontal: 10, paddingVertical: 6, borderRadius: 16, backgroundColor: c.accentSoft }}>
                    <ProviderBadge provider={p} size={20} />
                    <Text style={{ color: c.accent, fontWeight: "500" }}>{p.name}</Text>
                  </Pressable>
                ))}
                {!pickingProvider ? <Chip label={t("More…")} onPress={() => setPickingProvider(true)} /> : null}
              </View>
            ) : (
              <Pressable onPress={() => setPickingProvider(true)} style={{ flexDirection: "row", alignItems: "center", padding: 14 }} accessibilityRole="button" accessibilityLabel={t("Add sign-in method")}>
                <Icon name={I.add} color={c.accent} size={18} />
                <Text style={{ color: c.accent, marginLeft: 8, fontSize: 16 }}>{t("Add Sign-In Method")}</Text>
              </Pressable>
            )}
          </Section>
        ) : null}

        <Section title={t("Websites")}>
          {draft.websites.map((w) => (
            <View key={w.id} style={{ paddingHorizontal: 16, paddingVertical: 8 }}>
              <View style={{ flexDirection: "row", alignItems: "center" }}>
                <TextInput
                  testID="edit-website"
                  value={w.url}
                  onChangeText={(url) => setDraft((d) => ({ ...d, websites: d.websites.map((x) => (x.id === w.id ? { ...x, url } : x)) }))}
                  placeholder={t("https://example.com or androidapp://com.example")}
                  placeholderTextColor={c.tertiary}
                  autoCapitalize="none"
                  keyboardType="url"
                  style={{ flex: 1, color: c.text, fontSize: 16, paddingVertical: 6 }}
                />
                <IconButton icon={I.close} label={t("Remove website")} color={c.danger} size={16} onPress={() => setDraft((d) => ({ ...d, websites: d.websites.filter((x) => x.id !== w.id) }))} />
              </View>
              <Text onPress={() => setDraft((d) => ({ ...d, websites: d.websites.map((x) => (x.id === w.id ? { ...x, autofill: AUTOFILL_NEXT[x.autofill] } : x)) }))} style={{ color: c.accent, fontSize: 13 }}>
                {t("Autofill: {mode}", { mode: t(AUTOFILL_LABEL[w.autofill]) })}
              </Text>
            </View>
          ))}
          <Pressable onPress={() => setDraft((d) => ({ ...d, websites: [...d.websites, newWebsite()] }))} style={{ flexDirection: "row", alignItems: "center", padding: 14 }}>
            <Icon name={I.add} color={c.accent} size={18} />
            <Text style={{ color: c.accent, marginLeft: 8, fontSize: 16 }}>{t("Add Website")}</Text>
          </Pressable>
        </Section>

        <Places places={draft.locations ?? []} onChange={(locations) => setDraft((d) => ({ ...d, locations: locations.length ? locations : undefined }))} />

        <Section title={t("Notes")}>
          <TextInput value={draft.notes} onChangeText={(notes) => setDraft((d) => ({ ...d, notes }))} placeholder={t("Add notes")} placeholderTextColor={c.tertiary} multiline style={{ color: c.text, fontSize: 16, padding: 14, minHeight: 90, textAlignVertical: "top" }} />
        </Section>
        <Section title={t("Tags")} footer={t("Separate tags with commas. Use “/” to nest, e.g. Work/Clients.")}>
          <TextInput value={tags} onChangeText={setTags} placeholder={t("Add tags")} placeholderTextColor={c.tertiary} autoCapitalize="none" style={{ color: c.text, fontSize: 16, padding: 14 }} />
        </Section>
        <Section>
          <Pressable onPress={addSection} style={{ flexDirection: "row", alignItems: "center", padding: 14 }}>
            <Icon name={I.add} color={c.accent} size={18} />
            <Text style={{ color: c.accent, marginLeft: 8, fontSize: 16 }}>{t("Add Section")}</Text>
          </Pressable>
        </Section>
        <Section
          footer={
            storage
              ? storage.limit === null
                ? t("{used} of attachment storage used. Files can be up to 50 MB.", { used: formatBytes(storage.used) })
                : t("{used} of {limit} attachment storage used. Files can be up to 50 MB.", { used: formatBytes(storage.used), limit: formatBytes(storage.limit) })
              : t("Files can be up to 50 MB. They're encrypted on this device before they're uploaded.")
          }
        >
          <Pressable
            testID="edit-attach"
            accessibilityRole="button"
            accessibilityLabel={t("Add Attachment")}
            onPress={() =>
              Alert.alert(t("Add Attachment"), undefined, [
                { text: t("Photo Library"), onPress: () => void attach("photos") },
                { text: t("Files"), onPress: () => void attach("files") },
                { text: t("Cancel"), style: "cancel" },
              ])
            }
            style={{ flexDirection: "row", alignItems: "center", padding: 14 }}
            disabled={busy}
          >
            <Icon name={I.attach} color={c.accent} size={18} />
            <Text style={{ color: c.accent, marginLeft: 8, fontSize: 16 }}>{busy ? t("Uploading…") : t("Add Attachment")}</Text>
          </Pressable>
        </Section>
      </Screen>
    </KeyboardAvoidingView>
  );
}

function Chip({ label, on, onPress }: { label: string; on?: boolean; onPress: () => void }) {
  const c = useColors();
  return (
    <Pressable accessibilityRole="button" accessibilityLabel={label} onPress={onPress} style={{ paddingHorizontal: 12, paddingVertical: 7, borderRadius: 16, backgroundColor: on ? c.fill : c.accentSoft }}>
      <Text style={{ color: on ? c.accentText : c.accent, fontSize: 14, fontWeight: "500" }}>{label}</Text>
    </Pressable>
  );
}

function FieldEditor({ field: f, section, onChange, onRemove }: { field: Field; section: ItemSection; onChange: (p: Partial<Field>) => void; onRemove: () => void }) {
  const c = useColors();
  const [revealed, setRevealed] = useState(f.type !== "concealed");
  const input = (props: React.ComponentProps<typeof TextInput>) => (
    <TextInput placeholderTextColor={c.tertiary} autoCorrect={false} {...props} style={[{ color: c.text, fontSize: 16, paddingVertical: 4 }, props.style]} />
  );
  const isPasswordLike = f.type === "concealed";
  const setCode = (otp: string) => {
    if (!f.value) return onChange({ value: otp });
    Alert.alert(t("Replace the one-time password?"), t("This field already has one."), [
      { text: t("Cancel"), style: "cancel" },
      { text: t("Replace"), style: "destructive", onPress: () => onChange({ value: otp }) },
    ]);
  };
  const removable = section.id !== "main" || !["USERNAME", "PASSWORD"].includes(f.purpose ?? "");
  let body: React.ReactNode;
  switch (f.type) {
    case "address": {
      const a = f.address ?? { street: "", city: "", state: "", zip: "", country: "" };
      const set = (k: keyof typeof a, v: string) => onChange({ address: { ...a, [k]: v } });
      body = (
        <View>
          {input({ value: a.street, onChangeText: (v) => set("street", v), placeholder: t("Street") })}
          <View style={{ flexDirection: "row", gap: 8 }}>
            {input({ value: a.city, onChangeText: (v) => set("city", v), placeholder: t("City"), style: { flex: 2 } })}
            {input({ value: a.state, onChangeText: (v) => set("state", v), placeholder: t("State"), style: { flex: 1 } })}
          </View>
          <View style={{ flexDirection: "row", gap: 8 }}>
            {input({ value: a.zip, onChangeText: (v) => set("zip", v), placeholder: t("ZIP"), style: { flex: 1 } })}
            {input({ value: a.country, onChangeText: (v) => set("country", v), placeholder: t("Country"), style: { flex: 2 } })}
          </View>
        </View>
      );
      break;
    }
    case "menu":
    case "creditCardType":
      body = (
        <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6, paddingVertical: 4 }}>
          {(f.options ?? []).filter(Boolean).map((o) => (
            <Chip key={o} label={builtIn(o)} on={f.value === o} onPress={() => onChange({ value: f.value === o ? "" : o })} />
          ))}
        </View>
      );
      break;
    case "file":
      body = <Text style={{ color: c.text, fontSize: 16 }}>{f.file ? `${f.file.name} · ${formatSize(f.file.size)}` : t("No file")}</Text>;
      break;
    case "passkey":
      body = <Text style={{ color: c.text, fontSize: 16 }}>{f.passkey ? `${f.passkey.userName} · ${f.passkey.rpId}` : t("Passkey")}</Text>;
      break;
    case "reference":
      if (f.signIn) {
        const p = socialProvider(f.signIn.provider);
        body = (
          <View style={{ flexDirection: "row", alignItems: "center", gap: 10 }}>
            <ProviderBadge provider={p} size={24} />
            <Text style={{ color: c.text, fontSize: 16 }}>{p.name}</Text>
            {input({
              value: f.signIn.account ?? "",
              onChangeText: (account) => onChange({ signIn: { provider: f.signIn!.provider, ...(account ? { account } : {}) } }),
              placeholder: t("account (optional)"),
              autoCapitalize: "none",
              keyboardType: "email-address",
              style: { flex: 1 },
            })}
          </View>
        );
      } else body = <Text style={{ color: c.secondary, fontSize: 16 }}>{t("Linked item")}</Text>;
      break;
    case "multiline":
    case "sshKey":
      body = input({ value: f.value, onChangeText: (value) => onChange({ value }), multiline: true, placeholder: builtIn(f.label), style: [{ minHeight: 70, textAlignVertical: "top" }, f.type === "sshKey" ? mono : null] as never });
      break;
    case "monthYear":
      body = input({
        value: f.value.replace(/^(\d{4})-(\d{2})$/, "$2/$1"),
        onChangeText: (v) => {
          const m = /^(\d{1,2})\/(\d{4})$/.exec(v.trim());
          onChange({ value: m ? `${m[2]}-${m[1].padStart(2, "0")}` : v });
        },
        placeholder: t("MM/YYYY"),
        keyboardType: "numbers-and-punctuation",
      });
      break;
    case "date":
      body = input({ value: f.value, onChangeText: (value) => onChange({ value }), placeholder: t("YYYY-MM-DD"), keyboardType: "numbers-and-punctuation" });
      break;
    default:
      body = (
        <View style={{ flexDirection: "row", alignItems: "center" }}>
          {input({
            testID: `edit-field-${f.label}`,
            value: f.value,
            onChangeText: (value) => onChange({ value }),
            placeholder: f.type === "otp" ? t("otpauth://… or secret") : builtIn(f.label),
            secureTextEntry: isPasswordLike && !revealed,
            autoCapitalize: f.type === "text" && f.purpose !== "USERNAME" ? "sentences" : "none",
            keyboardType: f.type === "email" ? "email-address" : f.type === "url" ? "url" : f.type === "phone" ? "phone-pad" : f.type === "creditCardNumber" ? "number-pad" : "default",
            style: [{ flex: 1 }, isPasswordLike || f.type === "creditCardNumber" ? mono : null] as never,
          })}
          {f.type === "otp" ? <IconButton icon={I.qr} label={t("Scan QR code")} size={18} onPress={() => scanCode(setCode)} /> : null}
          {isPasswordLike ? <IconButton icon={revealed ? I.eyeOff : I.eye} label={revealed ? t("Conceal") : t("Reveal")} size={18} onPress={() => setRevealed(!revealed)} /> : null}
          {isPasswordLike ? <IconButton icon={I.generator} label={t("Generate password")} size={18} onPress={() => openGenerator((v) => onChange({ value: v }))} /> : null}
        </View>
      );
  }
  return (
    <View style={{ paddingHorizontal: 16, paddingVertical: 8 }}>
      <View style={{ flexDirection: "row", alignItems: "center" }}>
        {section.id !== "main" || !CATEGORY_LABELS.has(f.label) ? (
          <TextInput value={f.label} onChangeText={(label) => onChange({ label })} placeholder={t("label")} placeholderTextColor={c.tertiary} style={{ color: c.label, fontSize: 13, fontWeight: "500", flex: 1, paddingVertical: 2 }} />
        ) : (
          <Text style={{ color: c.label, fontSize: 13, fontWeight: "500", flex: 1 }}>{builtIn(f.label)}</Text>
        )}
        {removable ? <IconButton icon={I.close} label={t("Remove {label}", { label: builtIn(f.label) })} color={c.tertiary} size={14} onPress={onRemove} /> : null}
      </View>
      {body}
      {(f.type === "date" || f.type === "monthYear") && (f.value || alertDaysOf(f)) ? <AlertDays field={f} onChange={(alertDays) => onChange({ alertDays })} /> : null}
    </View>
  );
}

/** "Alert: 30 days before": tapping shows the choices */
function AlertDays({ field, onChange }: { field: Field; onChange: (days: number) => void }) {
  const c = useColors();
  const [open, setOpen] = useState(false);
  const days = alertDaysOf(field);
  return (
    <View>
      <Text testID={`alert-days-${field.label}`} accessibilityRole="button" onPress={() => setOpen(!open)} style={{ color: c.accent, fontSize: 13, paddingVertical: 2 }}>
        {t("Alert: {when}", { when: alertLabel(days) })}
      </Text>
      {open ? (
        <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 6, paddingVertical: 6 }}>
          {ALERT_CHOICES.map((d) => (
            <Chip key={d} label={alertLabel(d)} on={d === days} onPress={() => { onChange(d); setOpen(false); }} />
          ))}
        </View>
      ) : null}
    </View>
  );
}

/** Places the item belongs to: encrypted with it, like everything else in the item. */
function Places({ places, onChange }: { places: ItemLocation[]; onChange: (p: ItemLocation[]) => void }) {
  const c = useColors();
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const add = (at: { lat: number; lng: number }) => onChange([...places, newLocation("", at)]);
  function addText() {
    const at = parseCoordinates(text);
    if (!at) return Alert.alert(t("No coordinates found"), t("Paste coordinates like 48.8584, 2.2945 or a full map link. Short links don't contain the place."));
    add(at);
    setText("");
  }
  async function addHere() {
    setBusy(true);
    const at = await currentPosition();
    setBusy(false);
    if (at) add(at);
  }
  return (
    <Section title={t("Locations")} footer={t("Encrypted with the item. OpenPassword looks up your position only when you ask for it here, or if you turn on Nearby.")}>
      {places.map((p) => (
        <View key={p.id} style={{ paddingHorizontal: 16, paddingVertical: 8, flexDirection: "row", alignItems: "center" }}>
          <View style={{ flex: 1 }}>
            <TextInput testID="edit-place" value={p.name} onChangeText={(name) => onChange(places.map((x) => (x.id === p.id ? { ...x, name } : x)))} placeholder={t("Name, like Home or Office")} placeholderTextColor={c.tertiary} style={{ color: c.text, fontSize: 16, paddingVertical: 4 }} />
            <Text style={{ color: c.secondary, fontSize: 13 }}>{`${p.lat.toFixed(5)}, ${p.lng.toFixed(5)}`}</Text>
          </View>
          <IconButton icon={I.close} label={t("Remove place")} color={c.danger} size={16} onPress={() => onChange(places.filter((x) => x.id !== p.id))} />
        </View>
      ))}
      <View style={{ flexDirection: "row", alignItems: "center", paddingHorizontal: 16, paddingVertical: 8 }}>
        <TextInput testID="edit-coordinates" value={text} onChangeText={setText} onSubmitEditing={addText} placeholder={t("Coordinates or a map link")} placeholderTextColor={c.tertiary} autoCapitalize="none" autoCorrect={false} returnKeyType="done" style={{ flex: 1, color: c.text, fontSize: 16, paddingVertical: 6 }} />
        {text.trim() ? <IconButton icon={I.add} label={t("Add place")} size={18} onPress={addText} /> : null}
      </View>
      {canLocate() ? (
        <Pressable testID="edit-place-here" accessibilityRole="button" accessibilityLabel={t("Use Current Position")} disabled={busy} onPress={() => void addHere()} style={{ flexDirection: "row", alignItems: "center", padding: 14, opacity: busy ? 0.5 : 1 }}>
          <Icon name={I.place} color={c.accent} size={18} />
          <Text style={{ color: c.accent, marginLeft: 8, fontSize: 16 }}>{busy ? t("Finding your position…") : t("Use Current Position")}</Text>
        </Pressable>
      ) : null}
    </Section>
  );
}

const CATEGORY_LABELS = new Set(Object.values(CATEGORY_MAP).flatMap((d) => d.fields.map((f) => f.label)));
