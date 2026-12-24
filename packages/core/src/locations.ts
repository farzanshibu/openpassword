/** Places kept with items ("Location"), to show the items that are near you. Encrypted with the item. */
import { newId } from "./crypto.ts";
import type { Item, ItemLocation } from "./types.ts";

const RADIUS = 6_371_000;
const rad = (d: number) => (d * Math.PI) / 180;

/** great-circle distance in metres */
export function distanceMeters(a: { lat: number; lng: number }, b: { lat: number; lng: number }): number {
  const h = Math.sin(rad(b.lat - a.lat) / 2) ** 2 + Math.cos(rad(a.lat)) * Math.cos(rad(b.lat)) * Math.sin(rad(b.lng - a.lng) / 2) ** 2;
  return 2 * RADIUS * Math.asin(Math.min(1, Math.sqrt(h)));
}

export const isValidPlace = (p: { lat: number; lng: number }) => Number.isFinite(p.lat) && Number.isFinite(p.lng) && Math.abs(p.lat) <= 90 && Math.abs(p.lng) <= 180;

/** "48.8584, 2.2945", also with a leading name line or as a geo: / maps link; null when there are no coordinates */
export function parseCoordinates(text: string): { lat: number; lng: number } | null {
  const m = /(?:^|[=@:,\s(])(-?\d{1,2}(?:\.\d+)?)\s*(?:,|%2C)\s*(-?\d{1,3}(?:\.\d+)?)(?=$|[^\d.])/i.exec(text.trim());
  if (!m) return null;
  const p = { lat: Number(m[1]), lng: Number(m[2]) };
  return isValidPlace(p) ? p : null;
}

export const newLocation = (name: string, at: { lat: number; lng: number }): ItemLocation => ({ id: newId(), name, lat: at.lat, lng: at.lng });

/** Active items with a place within `radius` metres, nearest first. */
export function nearbyItems(items: Iterable<Item>, here: { lat: number; lng: number }, radius = 500): { item: Item; location: ItemLocation; distance: number }[] {
  const out: { item: Item; location: ItemLocation; distance: number }[] = [];
  for (const item of items) {
    if (item.trashedAt || item.archivedAt || item.template || !item.locations?.length) continue;
    const best = item.locations.filter(isValidPlace).map((location) => ({ item, location, distance: distanceMeters(here, location) })).sort((a, b) => a.distance - b.distance)[0];
    if (best && best.distance <= radius) out.push(best);
  }
  return out.sort((a, b) => a.distance - b.distance);
}
