import { NativeModule, requireOptionalNativeModule } from "expo";

export interface SpotlightEntry {
  id: string;
  title: string;
  /** user name; never a password, number or note */
  detail: string;
}

export interface AlertEntry {
  id: string;
  /** ms */
  at: number;
  title: string;
  body: string;
  /** opened when the notification is tapped */
  link: string;
}

export type LocationPermission = "granted" | "denied" | "undetermined";
export interface Position {
  lat: number;
  lng: number;
}

export interface WatchStatus {
  /** this phone and build can have a watch app */
  supported: boolean;
  paired: boolean;
  /** the OpenPassword watch app is on the watch */
  installed: boolean;
  /** the watch app has been opened once: it made its key and the phone has the public half */
  ready: boolean;
}

declare class OpwSystemModuleType extends NativeModule<{ onLink: () => void; onWatch: () => void }> {
  /** A link from a Spotlight result, App Intent or notification that opened the app (openpassword://…), once. */
  takeLink(): Promise<string | null>;
  /** iOS: replaces what Spotlight has for one account. */
  spotlightSet?(accountId: string, entries: SpotlightEntry[]): Promise<void>;
  /** iOS: removes one account from Spotlight, or everything when null. */
  spotlightClear?(accountId: string | null): Promise<void>;
  locationPermission(): Promise<LocationPermission>;
  /** Asks for "while using the app" access if it hasn't been asked yet. */
  requestLocation(): Promise<LocationPermission>;
  /** One position, now. Nothing is kept. */
  position(): Promise<Position>;
  notificationPermission(): Promise<LocationPermission>;
  requestNotifications(): Promise<LocationPermission>;
  /** Replaces the notifications scheduled for one account; an empty list also takes back the ones already shown. */
  setAlerts(accountId: string, entries: AlertEntry[]): Promise<void>;
  watchStatus(): Promise<WatchStatus>;
  /** Encrypts the items to the watch's key and hands them to the system to deliver. */
  watchSend(json: string): Promise<void>;
  /** Tells the watch to delete what it has, now or when it's next in reach. */
  watchWipe(): Promise<void>;
}

const mod = requireOptionalNativeModule<OpwSystemModuleType>("OpwSystem");
export default mod;
