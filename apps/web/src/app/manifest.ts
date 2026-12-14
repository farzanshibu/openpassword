import type { MetadataRoute } from "next";

/** Web app manifest (served as /manifest.webmanifest). Icons come from brand/ (npm run all in brand/). */
export default function manifest(): MetadataRoute.Manifest {
  return {
    name: "OpenPassword",
    short_name: "OpenPassword",
    description: "An end-to-end encrypted password manager.",
    start_url: "/app",
    display: "standalone",
    background_color: "#101010",
    theme_color: "#101010",
    icons: [
      { src: "/icon.svg", sizes: "any", type: "image/svg+xml", purpose: "any" },
      { src: "/icons/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
      { src: "/icons/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
      { src: "/icons/icon-maskable-192.png", sizes: "192x192", type: "image/png", purpose: "maskable" },
      { src: "/icons/icon-maskable-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
    ],
  };
}
