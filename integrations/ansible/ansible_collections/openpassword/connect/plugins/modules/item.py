#!/usr/bin/python
from __future__ import annotations

DOCUMENTATION = r"""
module: item
short_description: Create, update or delete OpenPassword items through Connect
author:
  - OpenPassword (@openpassword)
description:
  - Makes an item match what you give, and reports C(changed) only when something differs.
  - Only what you give is managed. Other fields, tags or notes of an existing item are left alone.
  - Returns no values. Read them with the P(openpassword.connect.secret#lookup) lookup.
  - Needs an access token created with C(--write).
  - Runs where the task runs, which is usually C(delegate_to=localhost), next to Connect.
options:
  vault:
    description: Vault name or id.
    type: str
    required: true
  title:
    description:
      - Name of the item. Without O(id), it identifies the item (ignoring case) and must be unique in the vault.
      - Archived items aren't found by name.
    type: str
  id:
    description: Id of an existing item. With it, O(title) renames the item.
    type: str
  category:
    description: Category of a new item (default V(login)). An existing item's category can't be changed.
    type: str
    choices: [login, secure-note, credit-card, identity, api-credential, document, bank-account, crypto-wallet,
      database, driver-license, email-account, medical-record, membership, outdoor-license, passport, password,
      reward-program, ssh-key, server, social-security-number, software-license, wireless-router, environment]
  state:
    description: V(absent) moves the item to Recently Deleted.
    type: str
    choices: [present, absent]
    default: present
  fields:
    description: Fields to set.
    type: list
    elements: dict
    suboptions:
      label:
        description: Field label or id.
        type: str
        required: true
      value:
        description: Its value. Required unless the field's O(fields[].state) is V(absent).
        type: str
      type:
        description:
          - Field type. A new field without a type is plain text (unless labelled C(password)), so give V(concealed)
            for secrets.
        type: str
        choices: [text, concealed, email, url, phone, date, monthYear, otp, menu, multiline, sshKey, creditCardNumber]
      section:
        description: Section title or id. Without it, the primary section is searched first, then the others.
        type: str
      state:
        description: V(absent) removes the field.
        type: str
        choices: [present, absent]
        default: present
  update_fields:
    description: V(on_create) sets O(fields) only when the item is created, so later manual changes (rotation) stay.
    type: str
    choices: [always, on_create]
    default: always
  tags:
    description: The item's tags (replaces them).
    type: list
    elements: str
  notes:
    description: The item's notes.
    type: str
  urls:
    description: The item's websites (replaces them).
    type: list
    elements: str
  favorite:
    description: Whether the item is a favorite.
    type: bool
extends_documentation_fragment:
  - openpassword.connect.connect
"""

EXAMPLES = r"""
- name: An API credential that exists, without overwriting a rotated value
  openpassword.connect.item:
    vault: Production
    title: payments
    category: api-credential
    update_fields: on_create
    fields:
      - label: credential
        value: "{{ lookup('ansible.builtin.password', '/dev/null', length=40) }}"
        type: concealed
    tags: [ansible]
  delegate_to: localhost

- name: Remove it
  openpassword.connect.item:
    vault: Production
    title: payments
    state: absent
  delegate_to: localhost
"""

RETURN = r"""
item:
  description: The item, without values. Not set when nothing exists (check mode, or V(absent)).
  returned: when there is an item
  type: dict
  sample: {"id": "…", "title": "payments", "category": "API_CREDENTIAL", "version": 2, "vault": {"id": "…", "name": "Production"}}
changed_attributes:
  description: Names of what was (or would be) changed, without values.
  returned: always
  type: list
  elements: str
"""

import re

from ansible.module_utils.basic import AnsibleModule, env_fallback

from ansible_collections.openpassword.connect.plugins.module_utils.client import (
    ConnectError,
    FieldInput,
    NotFoundError,
)
from ansible_collections.openpassword.connect.plugins.module_utils.common import make_client

CATEGORIES = [
    "login", "secure-note", "credit-card", "identity", "api-credential", "document", "bank-account",
    "crypto-wallet", "database", "driver-license", "email-account", "medical-record", "membership",
    "outdoor-license", "passport", "password", "reward-program", "ssh-key", "server",
    "social-security-number", "software-license", "wireless-router", "environment",
]  # fmt: skip
FIELD_TYPES = ["text", "concealed", "email", "url", "phone", "date", "monthYear", "otp", "menu", "multiline", "sshKey", "creditCardNumber"]  # fmt: skip
UNMANAGED_TYPES = ("address", "file", "reference", "passkey")


def stored_form(value, field_type):
    """The value as the server will store it, so an unchanged value compares equal."""
    if field_type in ("otp", "date", "email"):
        return value.strip()
    if field_type == "creditCardNumber":
        return re.sub(r"[\s-]", "", value)
    if field_type == "monthYear":
        m = re.fullmatch(r"(\d{4})-(\d{1,2})", value.strip())
        if m:
            return f"{m[1]}-{m[2].zfill(2)}"
        m = re.fullmatch(r"(\d{1,2})\s*/\s*(\d{2}|\d{4})", value.strip())
        if m:
            return f"{'20' + m[2] if len(m[2]) == 2 else m[2]}-{m[1].zfill(2)}"
    return value


def stored_url(url):
    url = url.strip()
    return url if not url or re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*:", url) else f"https://{url}"


def field_changes(module, item, wanted):
    """The fields to send: those that are missing, differ, or are to be removed."""
    changes = []
    for spec in wanted:
        current = item.field(spec["label"], spec["section"] or None)
        label = spec["label"]
        if spec["state"] == "absent":
            if current is not None:
                changes.append(FieldInput(label, section=spec["section"], delete=True))
            continue
        send = FieldInput(label, spec["value"], type=spec["type"], section=spec["section"])
        if current is None:
            changes.append(send)
            continue
        if current.type in UNMANAGED_TYPES:
            module.fail_json(msg=f'Field "{label}" is a {current.type} field: change it in OpenPassword.')
        field_type = spec["type"] or current.type
        value = stored_form(spec["value"], field_type)
        if field_type == "menu":
            same = value.strip().casefold() == (current.value or "").strip().casefold()
        else:
            same = value == (current.value or "")
        if field_type != current.type or not same:
            changes.append(send)
    return changes


def new_fields(wanted):
    return [
        FieldInput(f["label"], f["value"], type=f["type"], section=f["section"])
        for f in wanted
        if f["state"] == "present"
    ]


def find(module, client):
    """The item meant by id or title, or None."""
    params = module.params
    vault = params["vault"]
    if params["id"]:
        try:
            item = client.get_item(params["id"], vault=vault)
        except NotFoundError:
            client.get_vault(vault)  # a wrong vault name is an error, not an absent item
            return None
        # a name would match too
        return item if item.id == params["id"] else None
    hits = client.find_items(params["title"], vault=vault)
    if len(hits) > 1:
        module.fail_json(msg=f'Several items are called "{params["title"]}". Use id: {", ".join(h.id for h in hits)}')
    if hits:
        return client.get_item(hits[0].id, vault=vault)
    client.get_vault(vault)
    return None


def summary(item):
    return {
        "id": item.id,
        "title": item.title,
        "category": item.category,
        "version": item.version,
        "vault": {"id": item.vault.id, "name": item.vault.name},
    }


def run(module, client):
    p = module.params
    wanted = p["fields"] or []
    item = find(module, client)
    done = {"changed": False, "changed_attributes": []}

    if p["state"] == "absent":
        if item is None or item.state == "deleted":
            return done
        if not module.check_mode:
            client.delete_item(item.id, vault=p["vault"])
        return {"changed": True, "changed_attributes": ["state"], "item": summary(item)}

    if item is None:
        if p["id"]:
            module.fail_json(msg=f'No item with id "{p["id"]}" in vault "{p["vault"]}".')
        attributes = ["item"]
        if module.check_mode:
            return {"changed": True, "changed_attributes": attributes}
        item = client.create_item(
            p["vault"],
            p["title"],
            category=p["category"] or "login",
            fields=new_fields(wanted),
            tags=p["tags"],
            notes=p["notes"],
            urls=p["urls"],
            favorite=p["favorite"],
        )
        return {"changed": True, "changed_attributes": attributes, "item": summary(item)}

    if item.state == "deleted":
        module.fail_json(msg=f'"{item.title}" is in Recently Deleted: restore it first.')
    if p["category"] and p["category"] != item.category.lower().replace("_", "-"):
        module.fail_json(msg=f'"{item.title}" is a {item.category} item: the category can\'t be changed.')

    update = {}
    changed = []
    if p["id"] and p["title"] and p["title"].strip() != item.title:
        update["title"] = p["title"]
        changed.append("title")
    if p["tags"] is not None and {t.strip() for t in p["tags"] if t.strip()} != set(item.tags):
        update["tags"] = p["tags"]
        changed.append("tags")
    if p["notes"] is not None and p["notes"] != item.notes:
        update["notes"] = p["notes"]
        changed.append("notes")
    if p["urls"] is not None and [stored_url(u) for u in p["urls"] if u.strip()] != [u.url for u in item.urls]:
        update["urls"] = p["urls"]
        changed.append("urls")
    if p["favorite"] is not None and p["favorite"] != item.favorite:
        update["favorite"] = p["favorite"]
        changed.append("favorite")
    if p["update_fields"] == "always":
        fields = field_changes(module, item, wanted)
        if fields:
            update["fields"] = fields
            changed.extend(f"fields.{f.label}" for f in fields)

    if not update:
        return {**done, "item": summary(item)}
    if not module.check_mode:
        item = client.update_item(item.id, vault=p["vault"], **update)
    return {"changed": True, "changed_attributes": changed, "item": summary(item)}


def main():
    module = AnsibleModule(
        argument_spec={
            "url": {"type": "str", "fallback": (env_fallback, ["OPENPASSWORD_CONNECT_URL"])},
            "token": {"type": "str", "no_log": True, "fallback": (env_fallback, ["OPENPASSWORD_CONNECT_TOKEN"])},
            "allow_insecure_http": {"type": "bool"},
            "timeout": {"type": "float", "default": 30},
            "vault": {"type": "str", "required": True},
            "title": {"type": "str"},
            "id": {"type": "str"},
            "category": {"type": "str", "choices": CATEGORIES},
            "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
            "fields": {
                "type": "list",
                "elements": "dict",
                "options": {
                    "label": {"type": "str", "required": True},
                    "value": {"type": "str", "no_log": True},
                    "type": {"type": "str", "choices": FIELD_TYPES},
                    "section": {"type": "str"},
                    "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
                },
                "required_if": [("state", "present", ["value"])],
            },
            "update_fields": {"type": "str", "choices": ["always", "on_create"], "default": "always"},
            "tags": {"type": "list", "elements": "str"},
            "notes": {"type": "str", "no_log": True},
            "urls": {"type": "list", "elements": "str"},
            "favorite": {"type": "bool"},
        },
        required_one_of=[("title", "id")],
        supports_check_mode=True,
    )
    result, error = None, None
    try:
        result = run(module, make_client(module.params.get))
    except (ConnectError, ValueError, TypeError) as e:
        error = str(e)
    if error is not None:
        module.fail_json(msg=error)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
