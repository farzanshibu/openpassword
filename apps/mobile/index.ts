// Entry point: install native WebCrypto (react-native-quick-crypto, OpenSSL) before anything imports @openpassword/core.
import "./src/lib/polyfills";
import "expo-router/entry";
