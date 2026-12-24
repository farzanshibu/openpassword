import { File as FsFile } from "expo-file-system";
import * as Haptics from "expo-haptics";
import { router } from "expo-router";
import * as Sharing from "expo-sharing";
import { useEffect, useState } from "react";
import { ActivityIndicator, Alert, Linking, Pressable, Text, View } from "react-native";
import { decodeJwt, estimateBits, formatCardNumber, formatOtp, isConcealedField, parseOtp, strengthFromBits, STRENGTH_COLORS, totp, type Field, type ItemUsageField, type Item, t, tn } from "@openpassword/core";
import { copyText } from "@/lib/clipboard";
import { alertDaysOf, alertLabel, dateOf } from "@/lib/expiry";
import { downloadAttachment, reportUsage, useVault } from "@/lib/vault";
import { Icon, I, IconButton, mono, useToast } from "@/ui/kit";
import { useColors } from "@/ui/theme";
import { builtIn, dateLocale } from "@/lib/i18n";

let largeText = "";
export const takeLargeText = () => largeText;
export function showLargeType(text: string) {
  largeText = text;
  router.push("/large-type");
}

export function displayLabel(f: Field) {
  return f.label ? builtIn(f.label) : f.type;
}

/** The kind of field for item usage reports (never its value). */
export function usageField(f: Field): ItemUsageField {
  if (f.purpose === "USERNAME" || f.type === "email") return "username";
  if (f.type === "otp") return "otp";
  if (f.type === "creditCardNumber" || f.type === "creditCardType") return "card";
  if (f.purpose === "PASSWORD" || f.type === "concealed") return "password";
  return "other";
}

/**
 * One field of an item. `secrets`: the vault grants "View and copy passwords" — without it concealed fields
 * (passwords, card numbers, SSH keys, one-time passwords) can't be revealed, copied or shown in large type; filling
 * them through autofill still works (docs/vault-permissions.md, rule 1).
 */
export function FieldRow({ field, item, secrets = true }: { field: Field; item: Item; secrets?: boolean }) {
  const c = useColors();
  const toast = useToast();
  const [revealed, setRevealed] = useState(false);
  const concealed = isConcealedField(field) && field.type !== "otp";
  const locked = isConcealedField(field) && !secrets;

  async function copy(text: string, what = displayLabel(field)) {
    if (locked) return toast(t("This vault lets you fill this, but not view or copy it"));
    await copyText(text, concealed || field.type === "otp");
    void Haptics.selectionAsync();
    reportUsage(item, "copy", usageField(field));
    toast(t("Copied {label}", { label: what }));
  }
  function reveal() {
    if (!revealed) reportUsage(item, "reveal", usageField(field));
    setRevealed(!revealed);
  }

  if (field.type === "otp") return <OtpRow field={field} hidden={locked} onCopy={(code) => copy(code, t("one-time password"))} />;
  if (field.type === "file" && field.file) return <AttachmentRow field={field} item={item} />;
  if (field.type === "passkey" && field.passkey)
    return (
      <Block label={builtIn("passkey")}>
        <View style={{ flexDirection: "row", alignItems: "center" }}>
          <Icon name={I.passkey} size={18} color={c.accent} style={{ marginRight: 8 }} />
          <Text style={{ color: c.text, fontSize: 16, flex: 1 }}>
            {field.passkey.userName || t("Passkey")} · {field.passkey.rpId}
          </Text>
        </View>
        <Text style={{ color: c.secondary, fontSize: 12, marginTop: 4 }}>{t("Created {date}", { date: new Date(field.passkey.createdAt).toLocaleDateString(dateLocale()) })}</Text>
      </Block>
    );
  if (field.type === "reference")
    return <Block label={displayLabel(field)} onPress={() => field.ref && router.push({ pathname: "/item/[id]", params: { id: field.ref } })}><LinkedTitle id={field.ref} /></Block>;
  if (field.type === "address" && field.address) {
    const a = field.address;
    const text = [a.street, [a.city, a.state, a.zip].filter(Boolean).join(" "), a.country].filter(Boolean).join("\n");
    return (
      <Block label={displayLabel(field)} onPress={() => copy(text)}>
        <Text style={{ color: c.text, fontSize: 16 }}>{text}</Text>
      </Block>
    );
  }
  const value = field.value;
  const shown = field.type === "creditCardNumber" ? formatCardNumber(value) : field.type === "monthYear" ? value.replace(/^(\d{4})-(\d{2})$/, "$2/$1") : value;
  const isPassword = field.purpose === "PASSWORD" || (field.type === "concealed" && /password/i.test(field.label));
  const strength = isPassword && value && !locked ? strengthFromBits(estimateBits(value)) : null;
  return (
    <Block
      label={displayLabel(field)}
      onPress={() => copy(value)}
      right={
        <View style={{ flexDirection: "row" }}>
          {concealed && !locked ? <IconButton icon={revealed ? I.eyeOff : I.eye} label={revealed ? t("Conceal") : t("Reveal")} onPress={reveal} size={20} /> : null}
          {(concealed || isPassword) && !locked ? <IconButton icon={I.largeType} label={t("Show in large type")} onPress={() => showLargeType(value)} size={20} /> : null}
          {locked ? <Icon name={I.lock} size={16} color={c.tertiary} /> : null}
          {field.type === "url" && value ? <IconButton icon={I.open} label={t("Open")} onPress={() => void Linking.openURL(/^\w+:/.test(value) ? value : `https://${value}`)} size={20} /> : null}
        </View>
      }
    >
      <Text
        selectable={!concealed || revealed}
        style={[{ color: field.type === "url" ? c.accent : c.text, fontSize: 16 }, (concealed || field.type === "creditCardNumber") && mono]}
        numberOfLines={field.type === "multiline" || field.type === "sshKey" ? undefined : 3}
      >
        {concealed && !revealed ? "••••••••••" : concealed ? <ColoredSecret text={shown} /> : shown}
      </Text>
      {!concealed || revealed ? <Jwt value={value} /> : null}
      {field.type === "date" || field.type === "monthYear" ? <Reminder field={field} /> : null}
      {strength ? (
        <View style={{ flexDirection: "row", alignItems: "center", marginTop: 6 }}>
          <View style={{ flex: 1, height: 4, borderRadius: 2, backgroundColor: c.separator }}>
            <View style={{ width: `${strength.percent}%`, height: 4, borderRadius: 2, backgroundColor: STRENGTH_COLORS[strength.label] }} />
          </View>
          <Text style={{ color: c.secondary, fontSize: 12, marginLeft: 8 }}>{t(strength.label)}</Text>
        </View>
      ) : null}
    </Block>
  );
}

/** when Watchtower (and a notification, if they're on) warns about a date */
function Reminder({ field }: { field: Field }) {
  const c = useColors();
  const [now] = useState(() => Date.now());
  const days = alertDaysOf(field);
  const at = days ? dateOf(field) : null;
  if (at === null) return null;
  const expired = at < now;
  const soon = at - now < days * 86_400_000;
  return (
    <View style={{ flexDirection: "row", alignItems: "center", marginTop: 4 }}>
      <Icon name={I.bell} size={12} color={expired ? c.danger : soon ? c.warning : c.tertiary} style={{ marginRight: 5 }} />
      <Text style={{ color: expired ? c.danger : soon ? c.warning : c.secondary, fontSize: 12 }}>{expired ? t("Expired") : t("Alert: {when}", { when: alertLabel(days) })}</Text>
    </View>
  );
}

/** what a JSON Web Token says (its signature isn't checked) */
function Jwt({ value }: { value: string }) {
  const c = useColors();
  const jwt = decodeJwt(value);
  if (!jwt) return null;
  return (
    <View style={{ marginTop: 8 }}>
      <Text style={{ color: c.secondary, fontSize: 12 }}>
        {t("JSON Web Token")}
        {jwt.expiresAt == null ? "" : ` · ${t("expires {date}", { date: new Date(jwt.expiresAt).toLocaleString(dateLocale()) })}`}
      </Text>
      <Text selectable style={[{ color: c.text, fontSize: 12, marginTop: 4 }, mono]}>{JSON.stringify(jwt.payload, null, 2)}</Text>
    </View>
  );
}

/** Revealed passwords colour digits and symbols like the web app (blue digits, red symbols). */
export function ColoredSecret({ text }: { text: string }) {
  const c = useColors();
  return (
    <>
      {[...text].map((ch, i) => (
        <Text key={i} style={{ color: /\d/.test(ch) ? c.pwDigit : /[A-Za-z\s]/.test(ch) ? c.text : c.pwSymbol }}>
          {ch}
        </Text>
      ))}
    </>
  );
}

function LinkedTitle({ id }: { id?: string }) {
  const c = useColors();
  const it = useVault((s) => (id ? s.items[id] : undefined));
  return <Text style={{ color: c.accent, fontSize: 16 }}>{it?.title ?? t("Missing item")}</Text>;
}

/**
 * A field: label + value (tap copies or opens), with trailing buttons (reveal, large type, share…) as siblings of the
 * tappable area so VoiceOver / TalkBack can reach each of them.
 */
export function Block({ label, children, onPress, right, hint = t("Copies the value") }: { label: string; children: React.ReactNode; onPress?: () => void; right?: React.ReactNode; hint?: string }) {
  const c = useColors();
  const [pressed, setPressed] = useState(false);
  return (
    <View style={{ backgroundColor: pressed ? c.cardPressed : c.card, flexDirection: "row", alignItems: "center", paddingRight: right ? 8 : 0 }}>
      <Pressable
        accessibilityRole={onPress ? "button" : undefined}
        accessibilityLabel={label}
        accessibilityHint={onPress ? hint : undefined}
        disabled={!onPress}
        onPress={onPress}
        onPressIn={() => setPressed(true)}
        onPressOut={() => setPressed(false)}
        style={{ flex: 1, paddingLeft: 16, paddingRight: right ? 8 : 16, paddingVertical: 10 }}
      >
        <Text style={{ color: c.label, fontSize: 13, fontWeight: "500", marginBottom: 3 }}>{label}</Text>
        {children}
      </Pressable>
      {right}
    </View>
  );
}

function OtpRow({ field, onCopy, hidden }: { field: Field; onCopy: (code: string) => void; hidden?: boolean }) {
  const c = useColors();
  const params = parseOtp(field.value);
  const [state, setState] = useState<{ code: string; remaining: number } | null>(null);
  useEffect(() => {
    if (!params) return;
    let alive = true;
    const tick = () => totp(params).then((r) => alive && setState(r)).catch(() => {});
    tick();
    const timer = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [field.value]);
  if (!params) return <Block label={displayLabel(field)}><Text style={{ color: c.danger }}>{t("Invalid one-time password secret")}</Text></Block>;
  if (hidden)
    return (
      <Block label={displayLabel(field)} onPress={() => onCopy("")} right={<Icon name={I.lock} size={16} color={c.tertiary} />}>
        <Text style={[{ color: c.secondary, fontSize: 26, fontWeight: "600", letterSpacing: 2 }, mono]}>••• •••</Text>
      </Block>
    );
  const period = params.period;
  const remaining = state?.remaining ?? period;
  return (
    <Block
      label={displayLabel(field)}
      onPress={() => state && onCopy(state.code)}
      right={
        <View accessibilityLabel={tn("{count} seconds left", "{count} seconds left", remaining)} style={{ width: 30, height: 30, borderRadius: 15, borderWidth: 3, borderColor: remaining <= 5 ? c.danger : c.accent, alignItems: "center", justifyContent: "center" }}>
          <Text style={{ color: remaining <= 5 ? c.danger : c.text, fontSize: 11, fontWeight: "700" }}>{remaining}</Text>
        </View>
      }
    >
      <Text testID="otp-code" style={[{ color: remaining <= 5 ? c.danger : c.text, fontSize: 26, fontWeight: "600", letterSpacing: 2 }, mono]}>{state ? formatOtp(state.code) : "••• •••"}</Text>
    </Block>
  );
}

function AttachmentRow({ field, item }: { field: Field; item: Item }) {
  const c = useColors();
  const [busy, setBusy] = useState(false);
  const ref = field.file!;
  async function open(share: boolean) {
    setBusy(true);
    try {
      const f: FsFile = await downloadAttachment(item.vaultId, ref);
      if (!share && (await f.canPreview().catch(() => false))) await f.preview();
      else await Sharing.shareAsync(f.uri, { mimeType: ref.mime, dialogTitle: ref.name });
    } catch (e) {
      Alert.alert(t("Couldn't open the attachment"), e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Block label={displayLabel(field)} hint={t("Opens the attachment")} onPress={() => open(false)} right={busy ? <ActivityIndicator /> : <IconButton icon={I.share} label={t("Share attachment")} onPress={() => open(true)} size={20} />}>
      <View style={{ flexDirection: "row", alignItems: "center" }}>
        <Icon name={I.attach} size={16} color={c.secondary} style={{ marginRight: 6 }} />
        <Text style={{ color: c.text, fontSize: 16, flex: 1 }} numberOfLines={1}>{ref.name}</Text>
        <Text style={{ color: c.secondary, fontSize: 13 }}>{formatSize(ref.size)}</Text>
      </View>
    </Block>
  );
}

export function formatSize(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
