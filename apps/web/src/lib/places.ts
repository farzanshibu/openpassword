import { isValidPlace, parseCoordinates } from "@openpassword/core";

/** Coordinates as text, from a map app or in an OpenStreetMap, Google or Apple Maps link; null when there are none. */
export function parsePlace(text: string): { lat: number; lng: number } | null {
  const s = text.trim();
  const osm = /[?&#]mlat=(-?\d+(?:\.\d+)?)&mlon=(-?\d+(?:\.\d+)?)/.exec(s) ?? /#map=[\d.]+\/(-?\d+(?:\.\d+)?)\/(-?\d+(?:\.\d+)?)/.exec(s);
  // Google Maps: the marked place (!3d…!4d…) rather than the middle of the map (@…)
  const google = /!3d(-?\d+(?:\.\d+)?)!4d(-?\d+(?:\.\d+)?)/.exec(s);
  const m = osm ?? google;
  if (!m) return parseCoordinates(s);
  const at = { lat: Number(m[1]), lng: Number(m[2]) };
  return isValidPlace(at) ? at : null;
}

/** Six decimals are about ten centimetres: enough, and no false precision. */
export const roundCoordinate = (n: number) => Math.round(n * 1e6) / 1e6;

export const mapUrl = (p: { lat: number; lng: number }) => `https://www.openstreetmap.org/?mlat=${p.lat}&mlon=${p.lng}#map=16/${p.lat}/${p.lng}`;
