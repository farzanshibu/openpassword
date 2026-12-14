/**
 * The opw commands the extension uses. Values in opw's JSON are dropped as soon as it's parsed: everything that
 * comes out of here is names, types and references, except `read`, which is asked for by the user.
 */
import { OpwError, runOpw, type Opw } from "./opw.ts";
import type { FieldMeta, Ref } from "./refs.ts";

export interface VaultMeta {
  id: string;
  name: string;
  permission?: string;
}
export interface ItemMeta {
  id: string;
  title: string;
  category: string;
  vault: { id: string; name: string | null };
}
export interface ItemDetail extends ItemMeta {
  fields: FieldMeta[];
}
export interface EnvironmentMeta {
  id: string;
  name: string;
  vault: { id: string; name: string | null };
  variables: string[];
}

const itemMeta = (i: ItemMeta): ItemMeta => ({ id: i.id, title: i.title, category: i.category, vault: { id: i.vault.id, name: i.vault.name } });
const itemDetail = (i: ItemDetail): ItemDetail => ({
  ...itemMeta(i),
  fields: (i.fields ?? []).map((f) => ({ id: f.id, label: f.label, type: f.type, purpose: f.purpose, section: { id: f.section.id, label: f.section.label }, reference: f.reference })),
});

export class Client {
  private opw: Opw;
  private account: string;
  constructor(opw: Opw, account = "") {
    this.opw = opw;
    this.account = account;
  }

  /** global flags, before the command */
  get globals(): string[] {
    return this.account ? [`--account=${this.account}`] : [];
  }

  private async json<T>(args: string[], o: { input?: string; rest?: string[] } = {}): Promise<T> {
    // names go after "--", so one that starts with "-" isn't taken for a flag
    const out = await runOpw(this.opw, [...this.globals, ...args, "--format=json", ...(o.rest ? ["--", ...o.rest] : [])], { input: o.input });
    try {
      return JSON.parse(out) as T;
    } catch {
      throw new OpwError("opw didn't answer with JSON. Is it an OpenPassword CLI?");
    }
  }

  async vaults(): Promise<VaultMeta[]> {
    return (await this.json<VaultMeta[]>(["vault", "list"])).map((v) => ({ id: v.id, name: v.name, permission: v.permission }));
  }

  async items(vaultId: string): Promise<ItemMeta[]> {
    return (await this.json<ItemMeta[]>(["item", "list", `--vault=${vaultId}`])).map(itemMeta);
  }

  /** `item` and `vault` are names or ids. */
  async item(item: string, vault: string): Promise<ItemDetail> {
    return itemDetail(await this.json<ItemDetail>(["item", "get", `--vault=${vault}`], { rest: [item] }));
  }

  async environments(): Promise<EnvironmentMeta[]> {
    const list = await this.json<EnvironmentMeta[]>(["environment", "list"]);
    return list.map((e) => ({ id: e.id, name: e.name, vault: { id: e.vault.id, name: e.vault.name }, variables: [...e.variables] }));
  }

  /** The secret a reference points to. */
  async read(ref: Ref): Promise<string> {
    const r = await this.json<{ value: string; encoding: string }>(["read"], { rest: [ref.raw] });
    if (r.encoding !== "utf8") throw new OpwError("That reference is a file. Save it with: opw read <reference> -o <file>");
    return r.value;
  }

  /** A new item holding one concealed value. The value goes through stdin. */
  async createSecret(o: { title: string; vault: string; category: "api-credential" | "password"; value: string }): Promise<{ item: ItemDetail; reference: string }> {
    const label = o.category === "password" ? "password" : "credential";
    const template = { category: o.category, title: o.title, vault: o.vault, fields: [{ label, type: "concealed", value: o.value }] };
    const item = itemDetail(await this.json<ItemDetail>(["item", "create", "--template=-"], { input: JSON.stringify(template) }));
    const reference = item.fields.find((f) => f.label === label)?.reference;
    if (!reference) throw new OpwError(`Saved "${item.title}", but opw didn't return a reference to it.`);
    return { item, reference };
  }
}
