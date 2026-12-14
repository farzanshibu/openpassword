/**
 * The pages where OpenPassword offers to fill an SSH *public* key: the "add a key" pages of the big code hosts.
 * Exact host over https only — no subdomains, look-alikes, other ports or self-hosted instances. Pure (unit-tested):
 * the content script decides what to offer with it, the background checks the sender with it again.
 */

/** account keys and repository / project deploy keys */
const GITEA = [/^\/user\/settings\/keys\/?$/, /^\/[^/]+\/[^/]+\/settings\/keys(\/new)?\/?$/];

const PAGES: Record<string, RegExp[]> = {
  "github.com": [/^\/settings\/(keys|ssh\/new)\/?$/, /^\/settings\/keys\/new\/?$/, /^\/[^/]+\/[^/]+\/settings\/keys(\/new)?\/?$/],
  "gitlab.com": [/^\/-\/(user_settings|profile)\/(ssh_)?keys(\/new)?\/?$/, /^\/(.+\/)?-\/deploy_keys(\/new)?\/?$/, /^\/.+\/-\/settings\/repository\/?$/],
  "bitbucket.org": [/^\/account\/settings\/ssh-keys\/?$/, /^\/account\/user\/[^/]+\/ssh-keys\/?$/, /^\/[^/]+\/workspace\/settings\/ssh-keys\/?$/, /^\/[^/]+\/[^/]+\/admin\/(access-keys|deploy-keys)\/?$/],
  "codeberg.org": GITEA,
  "gitea.com": GITEA,
  "meta.sr.ht": [/^\/keys\/?$/],
  "dev.azure.com": [/^\/[^/]+\/_usersSettings\/keys\/?$/],
};

export const SSH_KEY_HOSTS = Object.keys(PAGES);

export function sshKeyPage(url: string): boolean {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.protocol !== "https:" || u.port || !Object.hasOwn(PAGES, u.hostname)) return false;
  return PAGES[u.hostname].some((re) => re.test(u.pathname));
}

/** What a textarea says about itself. */
export interface TextAreaHints {
  name?: string;
  id?: string;
  placeholder?: string;
  ariaLabel?: string;
  label?: string;
}

/** Is this the box for a public key? (These pages also have boxes for GPG keys, descriptions and the like.) */
export function isSshKeyBox(h: TextAreaHints): boolean {
  const all = [h.name, h.id, h.placeholder, h.ariaLabel, h.label].filter(Boolean).join(" ").toLowerCase();
  if (/gpg|pgp|principal|certificate authority/.test(all)) return false;
  // GitLab names its box key[key]
  return h.name === "key[key]" || /ssh[-_ ]?(rsa|ed25519|key|public)|ecdsa-sha2|public[-_ ]?key|deploy_key/.test(all);
}
