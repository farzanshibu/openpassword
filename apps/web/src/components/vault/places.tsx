"use client";
import { useId, useState } from "react";
import { LocateFixed, MapPin, MinusCircle, Plus } from "lucide-react";
import { newLocation, t, type ItemLocation } from "@openpassword/core";
import { Button, Input, cx } from "@/components/ui";
import { toast } from "@/components/ui/toast";
import { copyText } from "@/lib/clipboard";
import { desktopBridge } from "@/lib/desktop";
import { mapUrl, parsePlace, roundCoordinate } from "@/lib/places";
import { FieldShell } from "./field-view";

const coordinates = (l: { lat: number; lng: number }) => `${l.lat}, ${l.lng}`;

/** An item's places. The map only opens on a click: the map's site then learns the place, not which item it's from. */
export function PlacesView({ places }: { places: ItemLocation[] }) {
  return places.map((l) => (
    <FieldShell
      key={l.id}
      label={t("location")}
      onCopy={() => copyText(coordinates(l), t("Location copied"))}
      actions={
        <a href={mapUrl(l)} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1 rounded-md px-2 py-1 text-[12.5px] font-medium text-link hover:bg-hover">
          <MapPin size={13} /> {t("Open in OpenStreetMap")}
        </a>
      }
    >
      {l.name && <span className="block break-words">{l.name}</span>}
      <span className="text-[13px] text-fg2 tabular-nums">{coordinates(l)}</span>
    </FieldShell>
  ));
}

/** The browser's position, asked for only when the button is clicked. */
function position(): Promise<{ lat: number; lng: number }> {
  return new Promise((resolve, reject) =>
    navigator.geolocation.getCurrentPosition(
      (p) => resolve({ lat: roundCoordinate(p.coords.latitude), lng: roundCoordinate(p.coords.longitude) }),
      (e) => reject(new Error(e.code === e.PERMISSION_DENIED ? t("The browser doesn't let OpenPassword use your position. Allow it for this site, or enter the coordinates.") : t("Your position couldn't be found. Enter the coordinates instead."))),
      { enableHighAccuracy: true, timeout: 15_000, maximumAge: 60_000 },
    ),
  );
}

const inputCls = "w-full bg-transparent text-[14px] text-fg outline-none placeholder:text-fg3";

export function PlacesEditor({ places, onChange, adding, setAdding }: { places: ItemLocation[]; onChange: (l: ItemLocation[]) => void; adding: boolean; setAdding: (v: boolean) => void }) {
  const [name, setName] = useState("");
  const [where, setWhere] = useState("");
  const [locating, setLocating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const id = useId();
  // the desktop app doesn't hand out the computer's position
  const canLocate = typeof navigator !== "undefined" && !!navigator.geolocation && !desktopBridge();
  if (!places.length && !adding) return null;
  const close = () => (setAdding(false), setName(""), setWhere(""), setError(null));
  const add = () => {
    const at = parsePlace(where);
    if (!at) return setError(where.trim() ? t("No coordinates found. Paste them like “48.8584, 2.2945”, or a full map link (short links don't contain them).") : t("Enter coordinates or paste a map link."));
    onChange([...places, newLocation(name.trim(), { lat: roundCoordinate(at.lat), lng: roundCoordinate(at.lng) })]);
    close();
  };
  return (
    <div className="mt-3 rounded-xl bg-card ring-1 ring-line" data-places>
      <div className="divide-y divide-line">
        {places.map((l) => (
          <div key={l.id} className="flex items-center gap-2 px-4 py-2">
            <div className="min-w-0 flex-1">
              <div className="text-[12px] font-medium text-label">{t("location")}</div>
              <input aria-label={t("Name of the place")} placeholder={t("Name of the place")} className={cx(inputCls, "mt-0.5")} value={l.name} onChange={(e) => onChange(places.map((x) => (x.id === l.id ? { ...x, name: e.target.value } : x)))} />
              <div className="text-[12.5px] text-fg2 tabular-nums">{coordinates(l)}</div>
            </div>
            <button type="button" aria-label={t("Remove {field}", { field: l.name || t("location") })} onClick={() => onChange(places.filter((x) => x.id !== l.id))} className="rounded-full text-danger/80 hover:text-danger">
              <MinusCircle size={18} />
            </button>
          </div>
        ))}
        {adding ? (
          <div
            className="space-y-2 px-4 py-3"
            onKeyDown={(e) => {
              if (e.key !== "Enter" || !(e.target instanceof HTMLInputElement)) return;
              e.preventDefault();
              add();
            }}
          >
            <Input autoFocus aria-label={t("Name of the place")} placeholder={t("Name of the place")} value={name} onChange={(e) => setName(e.target.value)} />
            <Input
              aria-label={t("Coordinates or a map link")}
              placeholder={t("Coordinates or a map link")}
              aria-invalid={!!error}
              aria-describedby={error ? id : undefined}
              value={where}
              onChange={(e) => (setWhere(e.target.value), setError(null))}
            />
            {error && (
              <p id={id} role="alert" className="text-[12.5px] text-danger">
                {error}
              </p>
            )}
            <div className="flex flex-wrap items-center gap-2">
              {canLocate && (
                <Button
                  size="sm"
                  loading={locating}
                  icon={<LocateFixed size={13} />}
                  onClick={() => {
                    setLocating(true);
                    setError(null);
                    position()
                      .then((p) => setWhere(coordinates(p)))
                      .catch((e: Error) => toast(e.message, { icon: "error" }))
                      .finally(() => setLocating(false));
                  }}
                >
                  {t("Use My Position")}
                </Button>
              )}
              <span className="flex-1" />
              <Button size="sm" onClick={close}>
                {t("Cancel")}
              </Button>
              <Button size="sm" variant="primary" onClick={add}>
                {t("Add Place")}
              </Button>
            </div>
          </div>
        ) : (
          <button type="button" onClick={() => setAdding(true)} className="flex w-full items-center gap-1.5 px-4 py-2.5 text-[13px] font-medium text-link hover:bg-hover/60">
            <Plus size={14} /> {t("add another place")}
          </button>
        )}
      </div>
    </div>
  );
}
