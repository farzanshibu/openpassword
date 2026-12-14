import { createRoot } from "react-dom/client";
import { App } from "./App.tsx";
import "./popup.css";
import { initI18n } from "../shared/i18n.ts";

// the stored language first, so nothing flashes in English
void initI18n()
  .catch(() => {})
  .then(() => createRoot(document.getElementById("root")!).render(<App />));
