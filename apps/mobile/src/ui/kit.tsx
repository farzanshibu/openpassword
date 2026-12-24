/**
 * Small native-feeling UI kit: grouped lists (iOS Settings / Android Material style), rows, buttons, text fields,
 * icons (SF Symbols on iOS, Material Symbols on Android), item tiles and a toast.
 */
import { Image } from "expo-image";
import { SymbolView } from "expo-symbols";
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import {
  ActivityIndicator,
  Animated,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
  type ScrollViewProps,
  type StyleProp,
  type TextInputProps,
  type TextStyle,
  type ViewStyle,
} from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { hostname, primaryUrl, providerIconDomain, type Item, type SocialProvider } from "@openpassword/core";
import { useSiteIcon } from "@/lib/icons";
import { CATEGORY_STYLE, S, useColors, type SymbolPair } from "./theme";

// ───────────────────────────── icons ─────────────────────────────

export function Icon({ name, size = 20, color, style }: { name: SymbolPair; size?: number; color?: string; style?: StyleProp<ViewStyle> }) {
  const c = useColors();
  return (
    <SymbolView
      name={{ ios: name.ios as any, android: name.android as any }}
      size={size}
      tintColor={color ?? c.text}
      style={[{ width: size, height: size }, style]}
      fallback={<View style={{ width: size, height: size }} />}
    />
  );
}

export const I = {
  home: { ios: "house.fill", android: "home" },
  search: { ios: "magnifyingglass", android: "search" },
  shield: { ios: "checkmark.shield.fill", android: "shield" },
  settings: { ios: "gearshape.fill", android: "settings" },
  star: { ios: "star.fill", android: "star" },
  starOutline: { ios: "star", android: "star" },
  copy: { ios: "doc.on.doc", android: "content_copy" },
  eye: { ios: "eye", android: "visibility" },
  eyeOff: { ios: "eye.slash", android: "visibility_off" },
  open: { ios: "arrow.up.right.square", android: "open_in_new" },
  lock: { ios: "lock.fill", android: "lock" },
  unlock: { ios: "lock.open.fill", android: "lock_open" },
  faceid: { ios: "faceid", android: "fingerprint" },
  qr: { ios: "qrcode.viewfinder", android: "qr_code_scanner" },
  add: { ios: "plus", android: "add" },
  trash: { ios: "trash", android: "delete" },
  archive: { ios: "archivebox", android: "archive" },
  share: { ios: "square.and.arrow.up", android: "share" },
  edit: { ios: "pencil", android: "edit" },
  chevron: { ios: "chevron.right", android: "chevron_right" },
  person: { ios: "person.crop.circle", android: "person" },
  vault: { ios: "lock.square.stack.fill", android: "folder" },
  tag: { ios: "tag.fill", android: "sell" },
  sync: { ios: "arrow.triangle.2.circlepath", android: "sync" },
  offline: { ios: "wifi.slash", android: "wifi_off" },
  check: { ios: "checkmark", android: "check" },
  close: { ios: "xmark", android: "close" },
  more: { ios: "ellipsis.circle", android: "more_horiz" },
  regenerate: { ios: "arrow.clockwise", android: "restart_alt" },
  sliders: { ios: "slider.horizontal.3", android: "tune" },
  largeType: { ios: "textformat.size", android: "text_fields" },
  clock: { ios: "clock", android: "schedule" },
  attach: { ios: "paperclip", android: "attach_file" },
  passkey: { ios: "person.badge.key.fill", android: "passkey" },
  history: { ios: "clock.arrow.circlepath", android: "history" },
  signOut: { ios: "rectangle.portrait.and.arrow.right", android: "logout" },
  plane: { ios: "airplane", android: "flight" },
  autofill: { ios: "key.viewfinder", android: "password" },
  palette: { ios: "paintpalette.fill", android: "palette" },
  info: { ios: "info.circle.fill", android: "info" },
  generator: { ios: "wand.and.stars", android: "auto_awesome" },
  link: { ios: "link", android: "link" },
  language: { ios: "globe", android: "language" },
  warning: { ios: "exclamationmark.triangle.fill", android: "warning" },
  restore: { ios: "arrow.uturn.backward", android: "undo" },
  allItems: { ios: "square.grid.2x2.fill", android: "apps" },
  place: { ios: "mappin.and.ellipse", android: "location_on" },
  watch: { ios: "applewatch", android: "watch" },
  bell: { ios: "bell.fill", android: "notifications" },
  qrShow: { ios: "qrcode", android: "qr_code" },
  layers: { ios: "square.stack.3d.up.fill", android: "layers" },
  template: { ios: "doc.badge.plus", android: "note_add" },
  people: { ios: "person.2.fill", android: "group" },
} satisfies Record<string, SymbolPair>;

// ───────────────────────────── layout ─────────────────────────────

export function Screen({ children, style, ...rest }: ScrollViewProps & { children: ReactNode }) {
  const c = useColors();
  return (
    <ScrollView
      style={{ flex: 1, backgroundColor: c.bg }}
      contentContainerStyle={[{ paddingBottom: 48, paddingTop: 8 }, style]}
      contentInsetAdjustmentBehavior="automatic"
      automaticallyAdjustKeyboardInsets // iOS: the focused field scrolls clear of the keyboard
      keyboardShouldPersistTaps="handled"
      {...rest}
    >
      {children}
    </ScrollView>
  );
}

export function Section({ title, footer, children, style }: { title?: string; footer?: ReactNode; children: ReactNode; style?: StyleProp<ViewStyle> }) {
  const c = useColors();
  const kids = (Array.isArray(children) ? children.flat() : [children]).filter((k) => k !== null && k !== undefined && k !== false);
  return (
    <View style={[{ marginHorizontal: S.pad, marginTop: 20 }, style]}>
      {title ? <Text style={[styles.sectionTitle, { color: c.secondary }]}>{Platform.OS === "ios" ? title.toUpperCase() : title}</Text> : null}
      {kids.length ? (
        <View
          style={{
            backgroundColor: c.card,
            borderRadius: S.radius,
            overflow: "hidden",
          }}
        >
          {kids.map((k, i) => (
            <View key={i}>
              {k}
              {i < kids.length - 1 ? (
                <View
                  style={{
                    height: StyleSheet.hairlineWidth,
                    backgroundColor: c.separator,
                    marginLeft: 16,
                  }}
                />
              ) : null}
            </View>
          ))}
        </View>
      ) : null}
      {footer ? typeof footer === "string" ? <Text style={[styles.footer, { color: c.secondary }]}>{footer}</Text> : footer : null}
    </View>
  );
}

export interface RowProps {
  title: string;
  subtitle?: string;
  value?: string;
  left?: ReactNode;
  right?: ReactNode;
  icon?: SymbolPair;
  iconColor?: string;
  onPress?: () => void;
  onLongPress?: () => void;
  chevron?: boolean;
  destructive?: boolean;
  disabled?: boolean;
  mono?: boolean;
  titleStyle?: StyleProp<TextStyle>;
  numberOfLines?: number;
  testID?: string;
}

export function Row(p: RowProps) {
  const c = useColors();
  const content = (pressed: boolean) => (
    <View
      style={[
        styles.row,
        {
          backgroundColor: pressed ? c.cardPressed : c.card,
          opacity: p.disabled ? 0.45 : 1,
        },
      ]}
    >
      {p.left ?? (p.icon ? <Icon name={p.icon} color={p.iconColor ?? (p.destructive ? c.danger : c.accent)} size={20} style={{ marginRight: 14 }} /> : null)}
      <View style={{ flex: 1 }}>
        <Text numberOfLines={p.numberOfLines ?? 2} style={[{ fontSize: 16, color: p.destructive ? c.danger : c.text }, p.mono && styles.mono, p.titleStyle]}>
          {p.title}
        </Text>
        {p.subtitle ? (
          <Text numberOfLines={2} style={{ fontSize: 13, color: c.secondary, marginTop: 2 }}>
            {p.subtitle}
          </Text>
        ) : null}
      </View>
      {p.value ? (
        <Text
          numberOfLines={1}
          style={{
            fontSize: 15,
            color: c.secondary,
            marginLeft: 8,
            maxWidth: "50%",
          }}
        >
          {p.value}
        </Text>
      ) : null}
      {p.right}
      {(p.chevron ?? !!p.onPress) ? <Icon name={I.chevron} size={13} color={c.tertiary} style={{ marginLeft: 8 }} /> : null}
    </View>
  );
  if (!p.onPress && !p.onLongPress) return <View testID={p.testID}>{content(false)}</View>;
  return (
    <Pressable testID={p.testID} accessibilityRole="button" accessibilityLabel={p.title} disabled={p.disabled} onPress={p.onPress} onLongPress={p.onLongPress}>
      {({ pressed }) => content(pressed)}
    </Pressable>
  );
}

/** A row of choices (auto-lock time, clipboard time…): accessible buttons with a selected state. */
export function Choices<T extends string | number>({ options, value, onChange, label }: { options: { value: T; label: string }[]; value: T; onChange: (v: T) => void; label: string }) {
  const c = useColors();
  return (
    <View accessibilityRole="radiogroup" accessibilityLabel={label} style={{ flexDirection: "row", flexWrap: "wrap", padding: 10, gap: 8 }}>
      {options.map((o) => {
        const on = o.value === value;
        return (
          <Pressable
            key={String(o.value)}
            accessibilityRole="radio"
            accessibilityLabel={o.label}
            accessibilityState={{ selected: on, checked: on }}
            onPress={() => onChange(o.value)}
            style={({ pressed }) => ({ paddingHorizontal: 14, paddingVertical: 8, borderRadius: 16, backgroundColor: on ? c.fill : c.accentSoft, opacity: pressed ? 0.7 : 1 })}
          >
            <Text style={{ fontWeight: "600", fontSize: 14, color: on ? c.accentText : c.accent }}>{o.label}</Text>
          </Pressable>
        );
      })}
    </View>
  );
}

export function ToggleRow({
  title,
  subtitle,
  value,
  onChange,
  disabled,
  icon,
}: {
  title: string;
  subtitle?: string;
  value: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
  icon?: SymbolPair;
}) {
  const c = useColors();
  return (
    <Row
      title={title}
      subtitle={subtitle}
      icon={icon}
      chevron={false}
      right={
        <Switch
          accessibilityLabel={title}
          value={value}
          onValueChange={onChange}
          disabled={disabled}
          trackColor={{
            true: c.fill,
            false: Platform.OS === "android" ? c.inputBorder : undefined,
          }}
          thumbColor={Platform.OS === "android" ? "#ffffff" : undefined}
          ios_backgroundColor={c.inputBorder}
        />
      }
    />
  );
}

// ───────────────────────────── controls ─────────────────────────────

export function Button({
  title,
  onPress,
  kind = "primary",
  busy,
  disabled,
  icon,
  style,
  testID,
}: {
  title: string;
  onPress: () => void;
  kind?: "primary" | "secondary" | "plain" | "destructive";
  busy?: boolean;
  disabled?: boolean;
  icon?: SymbolPair;
  style?: StyleProp<ViewStyle>;
  testID?: string;
}) {
  const c = useColors();
  const bg = kind === "primary" ? c.fill : kind === "destructive" ? c.danger : kind === "secondary" ? c.accentSoft : "transparent";
  const fg = kind === "primary" || kind === "destructive" ? c.accentText : c.accent;
  return (
    <Pressable
      testID={testID}
      accessibilityRole="button"
      accessibilityLabel={title}
      disabled={disabled || busy}
      onPress={onPress}
      style={({ pressed }) => [styles.button, { backgroundColor: bg, opacity: disabled ? 0.45 : pressed ? 0.85 : 1, transform: [{ scale: pressed ? 0.97 : 1 }] }, style]}
    >
      {busy ? <ActivityIndicator color={fg} /> : icon ? <Icon name={icon} size={18} color={fg} style={{ marginRight: 8 }} /> : null}
      {!busy ? <Text style={{ color: fg, fontSize: 17, fontWeight: "600", textAlign: "center", flexShrink: 1 }}>{title}</Text> : null}
    </Pressable>
  );
}

export function IconButton({
  icon,
  onPress,
  label,
  color,
  size = 22,
}: {
  icon: SymbolPair;
  onPress: () => void;
  label: string;
  color?: string;
  size?: number;
}) {
  const c = useColors();
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      hitSlop={10}
      onPress={onPress}
      style={({ pressed }) => ({ padding: 6, opacity: pressed ? 0.5 : 1, transform: [{ scale: pressed ? 0.9 : 1 }] })}
    >
      <Icon name={icon} size={size} color={color ?? c.accent} />
    </Pressable>
  );
}

export function Field({ label, style, mono, ...rest }: TextInputProps & { label?: string; mono?: boolean }) {
  const c = useColors();
  return (
    <View style={{ marginBottom: 14 }}>
      {label ? (
        <Text
          style={{
            color: c.secondary,
            fontSize: 13,
            marginBottom: 6,
            fontWeight: "500",
          }}
        >
          {label}
        </Text>
      ) : null}
      <TextInput
        placeholderTextColor={c.tertiary}
        autoCorrect={false}
        style={[
          {
            backgroundColor: c.input,
            borderColor: c.inputBorder,
            borderWidth: StyleSheet.hairlineWidth * 2,
            borderRadius: 10,
            paddingHorizontal: 14,
            paddingVertical: Platform.OS === "ios" ? 13 : 10,
            fontSize: 16,
            color: c.text,
          },
          mono && styles.mono,
          style,
        ]}
        {...rest}
      />
    </View>
  );
}

export function Banner({
  text,
  kind = "info",
  icon,
  onPress,
}: {
  text: string;
  kind?: "info" | "warning" | "danger";
  icon?: SymbolPair;
  onPress?: () => void;
}) {
  const c = useColors();
  const color = kind === "warning" ? c.warning : kind === "danger" ? c.danger : c.accent;
  return (
    <Pressable
      onPress={onPress}
      disabled={!onPress}
      style={{
        marginHorizontal: S.pad,
        marginTop: 12,
        padding: 12,
        borderRadius: S.radius,
        backgroundColor: c.card,
        flexDirection: "row",
        alignItems: "center",
        borderLeftWidth: 4,
        borderLeftColor: color,
      }}
    >
      <Icon name={icon ?? (kind === "info" ? I.info : I.warning)} color={color} size={18} style={{ marginRight: 10 }} />
      <Text style={{ color: c.text, flex: 1, fontSize: 14 }}>{text}</Text>
    </Pressable>
  );
}

export function Empty({ title, subtitle, icon }: { title: string; subtitle?: string; icon?: SymbolPair }) {
  const c = useColors();
  return (
    <View style={{ alignItems: "center", padding: 40 }}>
      {icon ? <Icon name={icon} size={44} color={c.tertiary} /> : null}
      <Text
        style={{
          color: c.text,
          fontSize: 18,
          fontWeight: "600",
          marginTop: 12,
          textAlign: "center",
        }}
      >
        {title}
      </Text>
      {subtitle ? (
        <Text
          style={{
            color: c.secondary,
            fontSize: 14,
            marginTop: 6,
            textAlign: "center",
          }}
        >
          {subtitle}
        </Text>
      ) : null}
    </View>
  );
}

// ───────────────────────────── item tile / avatar ─────────────────────────────

export function ItemIcon({ item, size = 36 }: { item: Pick<Item, "category" | "title" | "websites">; size?: number }) {
  const st = CATEGORY_STYLE[item.category];
  const isLogin = (item.category === "LOGIN" || item.category === "PASSWORD") && primaryUrl(item);
  const logo = useSiteIcon(isLogin ? primaryUrl(item) : null);
  const letter = (isLogin ? hostname(primaryUrl(item)) : item.title).trim().charAt(0).toUpperCase();
  if (logo) return <LogoTile uri={logo} size={size} />;
  return (
    <View
      style={{
        width: size,
        height: size,
        borderRadius: size * 0.24,
        backgroundColor: st.color,
        alignItems: "center",
        justifyContent: "center",
      }}
    >
      {isLogin && letter ? (
        <Text style={{ color: "#fff", fontWeight: "700", fontSize: size * 0.45 }}>{letter}</Text>
      ) : (
        <Icon name={st.icon} size={size * 0.52} color="#fff" />
      )}
    </View>
  );
}

/** A website logo on a white rounded tile (logos are often transparent or dark). */
export function LogoTile({ uri, size }: { uri: string; size: number }) {
  return (
    <View
      style={{
        width: size,
        height: size,
        borderRadius: size * 0.24,
        backgroundColor: "#fff",
        alignItems: "center",
        justifyContent: "center",
        borderWidth: StyleSheet.hairlineWidth,
        borderColor: "#00000022",
        overflow: "hidden",
      }}
    >
      <Image source={{ uri }} style={{ width: size * 0.72, height: size * 0.72 }} contentFit="contain" accessibilityIgnoresInvertColors />
    </View>
  );
}

/** "Sign in with …" provider: its logo from the icon service, or a brand-coloured initial. */
export function ProviderBadge({ provider, size = 28 }: { provider: SocialProvider; size?: number }) {
  const logo = useSiteIcon(providerIconDomain(provider));
  if (logo) return <LogoTile uri={logo} size={size} />;
  return (
    <View
      style={{
        width: size,
        height: size,
        borderRadius: size * 0.24,
        backgroundColor: provider.color,
        alignItems: "center",
        justifyContent: "center",
      }}
    >
      <Text style={{ color: "#fff", fontWeight: "800", fontSize: size * 0.5 }}>{provider.name.charAt(0)}</Text>
    </View>
  );
}

/** A coloured rounded tile with a white symbol (category, vault, tag… rows on Home). */
export function Tile({ icon, color, size = 28 }: { icon: SymbolPair; color: string; size?: number }) {
  return (
    <View
      style={{
        width: size,
        height: size,
        borderRadius: size * 0.24,
        backgroundColor: color,
        alignItems: "center",
        justifyContent: "center",
      }}
    >
      <Icon name={icon} size={size * 0.55} color="#fff" />
    </View>
  );
}

export function CategoryIcon({ category, size = 30 }: { category: Item["category"]; size?: number }) {
  const st = CATEGORY_STYLE[category];
  return (
    <View
      style={{
        width: size,
        height: size,
        borderRadius: size * 0.24,
        backgroundColor: st.color,
        alignItems: "center",
        justifyContent: "center",
      }}
    >
      <Icon name={st.icon} size={size * 0.55} color="#fff" />
    </View>
  );
}

export function Avatar({ name, color, size = 40 }: { name: string; color?: string; size?: number }) {
  const initials = name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase())
    .join("");
  return (
    <View
      style={{
        width: size,
        height: size,
        borderRadius: size / 2,
        backgroundColor: color || "#0A6CF0",
        alignItems: "center",
        justifyContent: "center",
      }}
    >
      <Text style={{ color: "#fff", fontWeight: "700", fontSize: size * 0.38 }}>{initials || "?"}</Text>
    </View>
  );
}

// ───────────────────────────── toast ─────────────────────────────

const ToastCtx = createContext<(msg: string) => void>(() => {});
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [msg, setMsg] = useState<string | null>(null);
  const [opacity] = useState(() => new Animated.Value(0));
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const insets = useSafeAreaInsets();
  const toastBg = useColors().toast;
  const show = useCallback(
    (m: string) => {
      setMsg(m);
      if (timer.current) clearTimeout(timer.current);
      Animated.timing(opacity, {
        toValue: 1,
        duration: 150,
        useNativeDriver: true,
      }).start();
      timer.current = setTimeout(
        () =>
          Animated.timing(opacity, {
            toValue: 0,
            duration: 250,
            useNativeDriver: true,
          }).start(() => setMsg(null)),
        1800,
      );
    },
    [opacity],
  );
  useEffect(() => () => (timer.current ? clearTimeout(timer.current) : undefined), []);
  return (
    <ToastCtx.Provider value={show}>
      {children}
      {msg ? (
        <Animated.View
          pointerEvents="none"
          style={{
            position: "absolute",
            left: 0,
            right: 0,
            bottom: insets.bottom + 90,
            alignItems: "center",
            opacity,
          }}
        >
          <View
            accessibilityLiveRegion="polite"
            style={{
              backgroundColor: toastBg,
              paddingHorizontal: 18,
              paddingVertical: 11,
              borderRadius: 22,
            }}
          >
            <Text style={{ color: "#fff", fontSize: 15, fontWeight: "500" }}>{msg}</Text>
          </View>
        </Animated.View>
      ) : null}
    </ToastCtx.Provider>
  );
}

const styles = StyleSheet.create({
  sectionTitle: {
    fontSize: 13,
    marginBottom: 7,
    marginLeft: 16,
    fontWeight: Platform.OS === "ios" ? "400" : "600",
  },
  footer: { fontSize: 13, marginTop: 7, marginHorizontal: 16, lineHeight: 18 },
  row: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    minHeight: 50,
    paddingVertical: 10,
  },
  button: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    borderRadius: 12,
    paddingVertical: 14,
    paddingHorizontal: 18,
  },
  mono: { fontFamily: Platform.select({ ios: "Menlo", default: "monospace" }) },
});

export const mono = styles.mono;
