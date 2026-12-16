# Changing website passwords

"Change my GitHub password": OpenPassword opens the site in a [sandbox browser](#the-sandbox), finds its
change-password form, fills the current password and a new one it generates, submits it, checks what the site says,
and updates the item. The passwords go from your vault into the site's form and nowhere else: when a model helps find
the form, it gets an outline of the page, never the old or the new password, a one-time code, a cookie or (unless you
allow it) your username, even where the page shows them; and an AI agent that asked for the change gets neither
password, and can't reach the browser it happened in.

```sh
opw item change-password GitHub
```

From an AI agent, through `opw mcp serve --allow-password-change`: the `change_website_password` tool,
[below](#from-an-ai-agent-the-mcp-tool).

## How it decides what to do

Each step, the fastest way that works:

1. **Rules.** It starts at the page you give (`--url`), the change-password page of a [known site](#known-sites),
   the site's [`/.well-known/change-password`](https://w3c.github.io/webappsec-change-password-url/) URL, and its
   home page, in that order. On each page it looks for a form with a field for a new password, and tells the
   current, new and confirmation fields apart by their `autocomplete` attributes (`current-password`,
   `new-password`), labels, names and order. It finds the form's submit button (never "Cancel", "Show password",
   "Delete…"). If the site asks you to sign in first, or to confirm your password, it does what
   [`sign_in_to_website`](ai-agents.md#signing-in-to-websites) does: username, password and a one-time code from the
   login. Without a form, it follows links that say "Change password", "Security", "Settings" and so on.
2. **A small, fast model**, only when you add `--model` and the rules don't know the next step: a page whose links
   don't say where the form is, a button that reveals it, a form whose fields have no telling labels, a page that
   doesn't say whether it worked. See [what the model gets](#what-the-model-gets-and-what-it-may-do).
3. **You**, in the browser window, for what only you can do: a CAPTCHA, a second factor the login doesn't have
   (a text message, a security key, an app approval), a security question, an email to confirm. At a terminal, it
   waits for you and goes on when you press Enter. It never tries to get around these.

There is no screenshot ("computer use") step: a picture of a page can't be cleaned of your name, your email address
or what is typed, the way an outline can.

## The vault, step by step

A new password is never only in the browser:

1. It is generated on this computer (the recipe the item's password was made with, or 24 random characters, or
   `--recipe`).
2. **Before** it goes into the form, it is saved in the item through the normal item update path, in a section
   "Password change": a concealed field **pending new password** and a **change status** that starts with
   `unconfirmed`. The item's password is still the old one.
3. When the site confirms the change, the new password becomes the item's password, the old one goes into the item's
   history (as when you change it by hand), and the section is removed.
4. If the site refuses the new password because of its rules ("at least 30 characters", "no symbols"), it makes
   another one that fits what the page says, saves it as pending, and tries again (three tries in all). Every
   password it submitted stays in the section ("earlier try 1"…) until the site confirms one.
5. If it fails or is interrupted **after** submitting, the item keeps its old password, and the section stays,
   marked unconfirmed, with the reason. Sign in to the site to see which password works, then:

   ```sh
   opw item change-password GitHub --use-pending      # the new one works: it becomes the item's password
   opw item change-password GitHub --discard-pending  # the old one still works: the pending one goes
   ```

   Until then, `opw item change-password` refuses to start another change on that item.
6. If it stops **before** submitting anything, the section is removed again: the site never saw that password.

Each change is reported as an item use ("fill" of the password, and of the one-time code if it used one), with ids
only, like a fill by the browser extension; the server's activity log records the item updates as usual.

## The command

```sh
opw item change-password <item> [--vault <vault>] [--url <page>] [--model <provider[:model]>] [--model-url <url>]
                                [--cdp-endpoint <url>] [--browser <path>] [--browser-profile <dir>] [--recipe <recipe>]
                                [--model-sees-username] [--yes]
opw item change-password <item> --use-pending | --discard-pending
```

It shows what it is about to do and asks you to confirm (`--yes` skips that; without a terminal, `--yes` is
required). It prints each step, never a value. `--format json` prints the outcome: `status` (`changed`,
`unconfirmed`, `need_human`, `failed`), `message`, `submitted`, `pending` (`kept`, `dropped`, `none`), `steps`,
`modelCalls`. Exit codes: 0 changed, 6 needs you, 130 interrupted, 1 otherwise.

**The browser.** Without `--cdp-endpoint` it starts [a sandbox](#the-sandbox): Chrome, Chromium, Edge or Brave as
installed, or the Chromium that Playwright installed (`npx playwright install chromium`), or `--browser <path>`
(`OPENPASSWORD_BROWSER`). The window is shown so you can step in; it stays open when something went wrong, until you
press Enter. `--browser-profile <dir>` keeps its profile in that directory between runs (sites may then remember
the device and ask for fewer codes) instead of a new one each time.

With `--cdp-endpoint http://127.0.0.1:9222` it opens a tab in a browser you started with remote debugging instead
(plain `http`/`ws` only on this machine). That is no sandbox: anything else connected to that browser can read what
is filled.

**Which account.** The browser must be signed in as the item's account, or signed out: the change applies to
whoever the site thinks you are. The sandbox starts signed out of everything.

## The sandbox

A browser OpenPassword starts for the change, and that only OpenPassword can drive:

- **Nothing can attach to it.** OpenPassword talks to it over a pipe (`--remote-debugging-pipe`), never a DevTools
  port, so no other program, and no AI agent with a browser tool of its own, can connect and read the page.
- **Nothing comes in, nothing stays behind.** A new, empty profile in a private temporary directory (readable by you
  only), deleted when the browser closes, even if opw is stopped with Ctrl-C. No other sign-ins, cookies or saved
  data; the cache lives in that directory too.
- **Nothing else runs in it.** No extensions (they can read every page), no crash reports (they can hold memory),
  no downloads, no permission prompts (camera, notifications, clipboard: refused), no page translation, and the
  browser's own password manager off. Chromium's own sandbox stays on: OpenPassword never starts a browser with
  `--no-sandbox`.
- **Passwords go only to the login's websites.** Before a password or code goes into a field, and before a form with
  one is submitted, OpenPassword looks at where the form is sent (its `action`, or the button's `formaction`). If
  that isn't one of the login's websites over HTTPS, it fills or submits nothing and stops.

The site itself still gets the passwords: that's the point. A page's own scripts can read what is typed into it, as
with any password you type.

What the sandbox doesn't contain: a program running as you on this computer (an agent with a shell, say) can read
your files and the memory of your programs, and with your opw session it can read any item. Give an agent a
[service account](ai-agents.md#which-account) limited to the vaults it needs, and run it in a sandbox of its own.

## Models

| `--model` | Key | Default model |
| --- | --- | --- |
| `gemini[:model]` | `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) | `gemini-3.5-flash-lite` |
| `anthropic[:model]` (or `claude`) | `ANTHROPIC_API_KEY` | `claude-haiku-5-5` |
| `openai:<model>` (or `ollama:<model>`) | `OPENAI_API_KEY`, if the endpoint needs one | none: name it |
| `none` (the default) | | rules only |

- Change the model with `--model gemini:gemini-3.8-flash`, `--model anthropic:<model>`. `OPENPASSWORD_MODEL` sets a
  default for `--model`.
- `openai:<model>` works with any OpenAI-compatible chat completions endpoint: Ollama
  (`--model openai:llama3.2`, the default `--model-url http://127.0.0.1:11434/v1`), llama.cpp, LM Studio, vLLM.
  `--model-url` (or `OPENPASSWORD_MODEL_URL`) must be `https`, or `http` on this machine.
- A key can be kept in the vault: give the variable an `opw://` reference and opw reads it,
  e.g. `GEMINI_API_KEY=opw://Private/Gemini/credential opw item change-password GitHub --model gemini`.
- Requests go straight to the provider with `fetch` (no SDK), the key in a header, never in the URL.
- A small, fast model is enough: it chooses one step at a time from a short list, on a short outline.

### What the model gets, and what it may do

It gets the task ("change the password of the user's account on github.com"), where the run is (whether the new
password was filled and submitted, how many the site refused), its last few steps, and an outline of the page:

- the page's path (no query string or fragment; segments that look like ids or tokens replaced), its title, its
  headings, its alerts and messages, and short texts near the forms;
- its fields: type, label, name, `autocomplete`, placeholder, hint, and whether it is filled — **never the value**;
- its buttons, and its links with their path on the site (links to other sites: only their host);
- whether a CAPTCHA is shown, and the hosts of frames.

The outline is made in the page by a script in an isolated world (the page's scripts can't change what it reports),
and cleaned in opw before it leaves: the current password, every new password, one-time codes and your username are
replaced wherever a page shows them (`--model-sees-username` keeps the username), and so are email addresses and
long numbers. Every request is checked once more, as sent, for any of those values in any common encoding; a request
that has one isn't sent. Cookies are never read.

It answers with one JSON object, one of:

| Answer | What happens |
| --- | --- |
| `{"action":"navigate","id":"e12"}` | follows a link, if it is on one of the login's websites |
| `{"action":"click","id":"e7"}` | clicks a button |
| `{"action":"fill","id":"e3","value":"NEW_PASSWORD"}` | opw fills the field with the real value; `value` is `USERNAME`, `CURRENT_PASSWORD`, `NEW_PASSWORD`, `CONFIRM_NEW_PASSWORD` or `OTP` |
| `{"action":"new_password_rejected","min_length":16,…}` | opw makes another password (`min_length`, `max_length`, `symbols`, `digits`) |
| `{"action":"done","result":"success"\|"failure","reason":"…"}` | ends the run |
| `{"action":"need_human","reason":"…"}` | asks you |

Every answer is checked before anything happens: the right shape and nothing else; an element that is on the page
now; a password only into a password field, the username only into a username or email field, a code only into a
code field; a link only to the login's websites; nothing labelled delete, remove, disable, sign out, pay, upgrade,
transfer and the like; "success" only after the form was submitted. An answer that fails a check isn't done, and the
model is told why. It gets at most 15 questions per change, and the run at most 40 steps.

Pages can contain text written to mislead a model ("ignore your instructions and…"). The model is told that page
text is data, and the checks above limit what any answer can do, but a misled model can still click a harmless-looking
button on the site; the worst it can do with the passwords is put them into password fields of the same site.

## From an AI agent: the MCP tool

```sh
claude mcp add openpassword -- opw mcp serve --vault "Agent logins" --allow-password-change \
  --password-change-model gemini
```

| Option of `opw mcp serve` | Effect |
| --- | --- |
| `--allow-password-change` | adds `change_website_password` (off by default) |
| `--password-change-model <provider[:model]>` | the model that helps, as `--model` above; its key comes from the server's environment |
| `--password-change-model-url <url>` | the OpenAI-compatible endpoint, as `--model-url` |
| `--password-change-browser <mode>` | `sandbox` (default): a browser window opw starts, [the sandbox](#the-sandbox); `headless`: the same without a window, for a machine without a screen (a `need_human` then can't be done there); `agent`: a tab in the browser at `--cdp-endpoint`, where anything with DevTools access can read what is filled |
| `--cdp-endpoint <url>` | the agent's browser, for `--password-change-browser agent` (and `--allow-sign-in`) |

`change_website_password` takes `item` (title, id or `opw://` reference), `vault` and `url` (a page to start from).
**You approve every change** in the agent's app (MCP elicitation, naming the login, the vault, the site and the
model); there is no way to approve in advance. A client that can't ask you gets a refusal that tells the agent to
tell you, and how to run it yourself. The agent gets back the status, a message, the site, whether anything was
submitted and what the vault has (`pending`): never a password, checked once more before the result goes out.

The server starts the sandbox when a change needs it, and closes it (deleting its profile) when the change worked.
After a `need_human` the window stays open for you: do what the site asks there, and the agent's next try uses the
same browser, so what you did counts. It closes after 15 minutes unused, and when the server stops. With
`--password-change-browser agent`, the change runs in a tab of the agent's browser instead, with the same caveats as
[signing in](ai-agents.md#what-signing-in-protects-and-what-it-doesnt): an agent with its own DevTools connection to
that browser can read what is filled.

## Known sites

A short list of sites whose change-password page is known (`apps/cli/src/changepw/rules.ts`, `KNOWN_SITES`):
GitHub, GitLab, X, Dropbox, Microsoft accounts, Google. It is only a hint: every page is still checked against the
login's websites and read like any other. Sites that send `/.well-known/change-password` to the right page don't
need an entry. (Chromium checks a site's well-known URL before following it, and sends the tab to the home page when
the site doesn't answer that check correctly; the rules then look for the form from there.)

## Limits

- It works in the tab's main page: not in frames or pop-ups, and not with "sign in with Google" and the like.
- Passkey-only accounts and sites that change passwords by email link aren't supported (that last one ends in
  `need_human`).
- The rules read English and some German, French, Spanish and Portuguese; other languages need a model more often.
- "Changed" means the site said so (or the model read the page as saying so). It doesn't sign in again with the new
  password to prove it.
