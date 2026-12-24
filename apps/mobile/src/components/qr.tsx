import { useMemo } from "react";
import { View } from "react-native";
import { qrModules } from "@/lib/qr";

/** A QR code drawn with plain views: its text (a Wi-Fi password) never becomes an image file or a cached URL. */
export function QrCode({ text, size, label }: { text: string; size: number; label: string }) {
  const rows = useMemo(() => qrModules(text), [text]);
  if (!rows) return null;
  const quiet = 4;
  // whole points per module, or thin gaps show between them
  const cell = Math.max(1, Math.floor(size / (rows.length + quiet * 2)));
  return (
    <View accessible accessibilityRole="image" accessibilityLabel={label} style={{ backgroundColor: "#fff", padding: quiet * cell, borderRadius: 12 }}>
      {rows.map((row, r) => {
        const runs: { dark: boolean; n: number }[] = [];
        for (const dark of row) {
          const last = runs[runs.length - 1];
          if (last?.dark === dark) last.n++;
          else runs.push({ dark, n: 1 });
        }
        return (
          <View key={r} style={{ flexDirection: "row", height: cell }}>
            {runs.map((run, i) => (
              <View key={i} style={{ width: run.n * cell, height: cell, backgroundColor: run.dark ? "#000" : "#fff" }} />
            ))}
          </View>
        );
      })}
    </View>
  );
}
