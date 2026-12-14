import type { Item } from "../types.ts";

export type ImportFormatId =
  | "1pux"
  | "1password-csv"
  | "bitwarden-json"
  | "bitwarden-csv"
  | "lastpass-csv"
  | "chrome-csv"
  | "firefox-csv"
  | "safari-csv"
  | "dashlane-csv"
  | "proton-pass-json"
  | "proton-pass-csv"
  | "keepass-xml"
  | "keeper-csv"
  | "keeper-json"
  | "enpass-json"
  | "nordpass-csv"
  | "cxf"
  | "openpassword-encrypted"
  | "openpassword-json"
  | "generic-csv";

/** A file to import: its name and raw bytes. */
export interface ImportFile {
  name: string;
  bytes: Uint8Array<ArrayBuffer>;
}

export interface ImportOptions {
  /** id of the person importing (createdBy / updatedBy) */
  userId?: string;
  /** passphrase for encrypted files (OpenPassword encrypted export) */
  passphrase?: string;
}

/** A vault (or account/collection) in the source file. Items point to it by `key`. */
export interface SourceVault {
  key: string;
  name: string;
  description: string;
  /** the source's personal/private vault (1Password "P" vaults, Proton's first vault…) */
  personal: boolean;
}

/** An attachment carried by the file. File fields in imported items have `file.fileId = "import:<key>"`. */
export interface ImportedFile {
  key: string;
  name: string;
  mime: string;
  size: number;
  read(): Promise<Uint8Array<ArrayBuffer>>;
}

export interface ImportedItem {
  /** the item to save; `vaultId` is filled in when the import is applied */
  item: Item;
  /** key of the source vault it came from (see ImportResult.vaults) */
  vault?: string;
}

/** An entry in the file that wasn't imported (or a part of one that couldn't be). */
export interface ImportNote {
  title: string;
  message: string;
}

export interface ImportResult {
  format: ImportFormatId;
  formatName: string;
  vaults: SourceVault[];
  items: ImportedItem[];
  files: Record<string, ImportedFile>;
  /** entries that weren't imported at all */
  skipped: ImportNote[];
  /** entries imported with something missing or changed */
  warnings: ImportNote[];
}

export class ImportError extends Error {
  /** "encrypted" = the file is encrypted and can't be read (or needs a passphrase); "format" = not this format */
  code: "encrypted" | "format" | "passphrase" | "unsupported";
  constructor(message: string, code: ImportError["code"] = "format") {
    super(message);
    this.code = code;
  }
}

export const PENDING_FILE_PREFIX = "import:";
