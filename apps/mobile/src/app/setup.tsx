import { Redirect, useLocalSearchParams } from "expo-router";
import { encodeSetupCode, parseSetupCode } from "@openpassword/core";

/** openpassword://setup?v=1&server=…&email=…&key=… opened from a scanned QR code or a link. */
export default function SetupLink() {
  const p = useLocalSearchParams<{ v?: string; server?: string; email?: string; key?: string }>();
  let code = null;
  try {
    code = parseSetupCode(encodeSetupCode({ server: p.server ?? "", email: p.email ?? "", secretKey: p.key ?? "" }));
  } catch {
    code = null;
  }
  if (!code || p.v !== "1") return <Redirect href="/" />;
  return <Redirect href={{ pathname: "/sign-in", params: { server: code.server, email: code.email, key: code.secretKey } }} />;
}
